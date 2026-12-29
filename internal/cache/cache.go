// Package cache provides a content-addressed build cache for pipeline artifacts.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/kyleseneker/tinybpf/internal/files"
)

const (
	formatVersion = "v1"
	DefaultMaxAge = 30 * 24 * time.Hour // 30 days
)

// Store is a content-addressed cache backed by a directory on disk.
type Store struct {
	dir string
}

// DefaultDir returns the default cache directory, respecting $XDG_CACHE_HOME, unless it is relative, as its specification
// says: that would be a cache in each directory a build runs in. Without a home directory there is none: others could put
// objects in one they can write to, such as the system's temporary directory.
func DefaultDir() (string, error) {
	base := os.Getenv("XDG_CACHE_HOME")
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cache: find the home directory: %w", err)
		}
		base = filepath.Join(home, ".cache")
	}
	return filepath.Join(base, "tinybpf", formatVersion), nil
}

// Open creates a Store at DefaultDir, creating the directory if needed.
func Open() (*Store, error) {
	dir, err := DefaultDir()
	if err != nil {
		return nil, err
	}
	return NewStore(dir)
}

// NewStore creates a Store at the given directory, creating it if needed.
func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("cache: create directory: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the root directory of the cache store.
func (s *Store) Dir() string {
	return s.dir
}

// Lookup returns the artifact cached under key, and true if there is one that is whole: a crash of the system can leave
// a part of one. It marks the artifact used, so Evict, which removes the artifacts unused longest, keeps it.
func (s *Store) Lookup(key string) ([]byte, bool) {
	p := s.path(key)
	entry, err := os.ReadFile(p)
	if err != nil || len(entry) < sha256.Size {
		return nil, false
	}
	data := entry[sha256.Size:]
	if sha256.Sum256(data) != [sha256.Size]byte(entry) {
		return nil, false
	}
	now := time.Now()
	return data, os.Chtimes(p, now, now) == nil
}

// Put copies the file at srcPath into the cache under the given key, after its SHA-256, which Lookup checks.
func (s *Store) Put(key, srcPath string) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("cache: read source: %w", err)
	}
	sum := sha256.Sum256(data)
	return files.Write(s.path(key), slices.Concat(sum[:], data))
}

// Key returns the cache key of what parts describe: the SHA-256 of their JSON encoding, which tells apart any two
// lists of parts that differ, such as a string that holds a separator and the two strings either side of it.
func Key(parts ...any) (string, error) {
	data, err := json.Marshal(parts)
	if err != nil {
		return "", fmt.Errorf("cache: encoding a key: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// modulePath is tinybpf's module path.
const modulePath = "github.com/kyleseneker/tinybpf"

var (
	buildIdentityOnce sync.Once
	buildIdentity     string
)

// BuildIdentity returns what identifies the tinybpf code that is running. A build from the module cache, as a `go
// install` of a version and a program depending on tinybpf are, is identified by the module's version and checksum.
// Any other, such as one from a working tree, whose edits its build info can't tell apart, is identified by a digest
// of the running executable.
func BuildIdentity() string {
	buildIdentityOnce.Do(func() {
		bi, _ := debug.ReadBuildInfo()
		buildIdentity = identity(bi, executableDigest)
	})
	return buildIdentity
}

// identity returns the identity of the tinybpf module in the build bi: its version and checksum, following a replace
// directive, or digest's result when bi has no checksum for it.
func identity(bi *debug.BuildInfo, digest func() string) string {
	if bi == nil {
		return digest()
	}
	mod := &bi.Main
	if mod.Path != modulePath {
		mod = nil
		for _, dep := range bi.Deps {
			if dep.Path == modulePath {
				mod = dep
				break
			}
		}
	}
	if mod != nil && mod.Replace != nil {
		mod = mod.Replace
	}
	if mod == nil || mod.Sum == "" {
		return digest()
	}
	return mod.Path + "@" + mod.Version + " " + mod.Sum
}

// executableDigest returns a digest of the running executable, or a value unique to the process if it can't be read.
func executableDigest() string {
	if exe, err := os.Executable(); err == nil {
		if h, err := HashFile(exe); err == nil {
			return h
		}
	}
	return fmt.Sprintf("unhashable-%d-%d", os.Getpid(), time.Now().UnixNano())
}

// HashFile returns the hex-encoded SHA-256 digest of a file's contents.
func HashFile(path string) (hash string, retErr error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() {
		if cErr := f.Close(); retErr == nil {
			retErr = cErr
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashFiles returns a hash of the contents of the files paths, in order. It hashes their digests, so moving bytes from
// the end of one file to the start of the next changes it.
func HashFiles(paths []string) (string, error) {
	h := sha256.New()
	for _, p := range paths {
		digest, err := HashFile(p)
		if err != nil {
			return "", err
		}
		h.Write([]byte(digest))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Clean removes all cached artifacts.
func (s *Store) Clean() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(s.dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// Evict removes the cached artifacts that have not been stored or looked up within maxAge.
func (s *Store) Evict(maxAge time.Duration) (int, error) {
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	var errs []error

	shards, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}

	for _, shard := range shards {
		if !shard.IsDir() {
			continue
		}
		shardPath := filepath.Join(s.dir, shard.Name())
		entries, err := os.ReadDir(shardPath)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if info.ModTime().Before(cutoff) {
				if err := os.Remove(filepath.Join(shardPath, e.Name())); err == nil {
					removed++
				} else {
					errs = append(errs, err)
				}
			}
		}
		// Remove empty shard directories.
		remaining, _ := os.ReadDir(shardPath)
		if len(remaining) == 0 {
			_ = os.Remove(shardPath)
		}
	}
	return removed, errors.Join(errs...)
}

// path returns the on-disk path for a cache key, using the first two hex
// characters as a shard directory.
func (s *Store) path(key string) string {
	shard := key[:2]
	return filepath.Join(s.dir, shard, key)
}
