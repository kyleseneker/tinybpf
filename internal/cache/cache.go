// Package cache provides a content-addressed build cache for pipeline artifacts.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	formatVersion = "v1"
	DefaultMaxAge = 30 * 24 * time.Hour // 30 days
)

// Store is a content-addressed cache backed by a directory on disk.
type Store struct {
	dir string
}

// DefaultDir returns the default cache directory, respecting $XDG_CACHE_HOME.
func DefaultDir() string {
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = os.TempDir()
		}
		base = filepath.Join(home, ".cache")
	}
	return filepath.Join(base, "tinybpf", formatVersion)
}

// Open creates a Store at DefaultDir, creating the directory if needed.
func Open() (*Store, error) {
	return NewStore(DefaultDir())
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

// Lookup returns the path to a cached artifact and true if the key exists.
func (s *Store) Lookup(key string) (string, bool) {
	p := s.path(key)
	if _, err := os.Stat(p); err != nil {
		return "", false
	}
	return p, true
}

// Put copies the file at srcPath into the cache under the given key.
func (s *Store) Put(key, srcPath string) error {
	dst := s.path(key)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("cache: create shard dir: %w", err)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("cache: read source: %w", err)
	}
	defer func() { _ = src.Close() }()
	return atomicWrite(dst, src)
}

// atomicWrite streams r into dst via a temp file and atomic rename so that
// readers never see a partially-written artifact.
func atomicWrite(dst string, r io.Reader) (retErr error) {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return fmt.Errorf("cache: create temp: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if retErr != nil {
			cleanupTempFile(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, r); err != nil {
		return fmt.Errorf("cache: write: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cache: close: %w", err)
	}
	return os.Rename(tmpPath, dst)
}

// cleanupTempFile removes a temp file on a best-effort basis.
func cleanupTempFile(path string) {
	_ = os.Remove(path)
}

// Key computes a SHA-256 cache key from the concatenation of all parts.
func Key(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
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

// Evict removes cached artifacts that have not been accessed within maxAge.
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

// SortedSections returns a deterministic string representation of a
// section map for use in cache keys.
func SortedSections(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(m[k])
	}
	return b.String()
}
