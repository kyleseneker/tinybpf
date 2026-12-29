package cache

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestDefaultDir(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T)
		contain string
		wantErr string
	}{
		{
			name: "respects XDG_CACHE_HOME",
			setup: func(t *testing.T) {
				t.Helper()
				t.Setenv("XDG_CACHE_HOME", "/tmp/xdg-test")
			},
			contain: filepath.Join("/tmp/xdg-test", "tinybpf", formatVersion),
		},
		{
			name: "falls back to home/.cache",
			setup: func(t *testing.T) {
				t.Helper()
				t.Setenv("XDG_CACHE_HOME", "")
			},
			contain: filepath.Join(".cache", "tinybpf", formatVersion),
		},
		{
			name: "ignores a relative XDG_CACHE_HOME",
			setup: func(t *testing.T) {
				t.Helper()
				t.Setenv("XDG_CACHE_HOME", "xdg-test")
				t.Setenv("HOME", "/home/dev")
			},
			contain: filepath.Join("/home/dev/.cache", "tinybpf", formatVersion),
		},
		{
			name: "none without a home",
			setup: func(t *testing.T) {
				t.Helper()
				t.Setenv("XDG_CACHE_HOME", "")
				t.Setenv("HOME", "")
			},
			wantErr: "$HOME is not defined",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup(t)
			got, err := DefaultDir()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("DefaultDir() = %q, %v, want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil || !strings.Contains(got, tt.contain) {
				t.Errorf("DefaultDir() = %q, %v, want to contain %q", got, err, tt.contain)
			}
		})
	}
}

func TestNewStore(t *testing.T) {
	tests := []struct {
		name    string
		dir     string
		wantErr bool
	}{
		{
			name: "creates directory",
			dir:  filepath.Join(t.TempDir(), "new-cache"),
		},
		{
			name: "existing directory is fine",
			dir:  t.TempDir(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewStore(tt.dir)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if s.Dir() != tt.dir {
				t.Errorf("Dir() = %q, want %q", s.Dir(), tt.dir)
			}
			info, err := os.Stat(tt.dir)
			if err != nil {
				t.Fatalf("directory not created: %v", err)
			}
			if !info.IsDir() {
				t.Error("expected directory")
			}
		})
	}
}

func TestLookup(t *testing.T) {
	tests := []struct {
		name    string
		isPut   bool
		since   func(path string) error // what became of the entry since it was put
		wantHit bool
	}{
		{name: "nothing put"},
		{name: "an entry", isPut: true, wantHit: true},
		{
			name:  "an entry put long ago, which it marks used, so Evict keeps it",
			isPut: true,
			since: func(path string) error {
				old := time.Now().Add(-2 * DefaultMaxAge)
				return os.Chtimes(path, old, old)
			},
			wantHit: true,
		},
		{
			name:  "an entry that lost its end",
			isPut: true,
			since: func(path string) error { return os.Truncate(path, sha256.Size+3) },
		},
		{
			name:  "an entry that lost its contents",
			isPut: true,
			since: func(path string) error { return os.Truncate(path, 0) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			key := "ab" + strings.Repeat("0", 62)
			if tt.isPut {
				if err := s.Put(key, testutil.WriteFile(t, t.TempDir(), "src", "data")); err != nil {
					t.Fatal(err)
				}
			}
			if tt.since != nil {
				if err := tt.since(s.path(key)); err != nil {
					t.Fatal(err)
				}
			}
			data, hit := s.Lookup(key)
			if hit != tt.wantHit || hit && string(data) != "data" || !hit && data != nil {
				t.Fatalf("Lookup = %q, %v; want what was put only with a hit, %v", data, hit, tt.wantHit)
			}
			if n, err := s.Evict(DefaultMaxAge); hit && (err != nil || n != 0) {
				t.Errorf("Evict = %d, %v; want the entry kept", n, err)
			}
		})
	}
}

func TestPut(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, s *Store, key string) string
		wantErr bool
		check   func(t *testing.T, s *Store, key string)
	}{
		{
			name: "stores and retrieves artifact",
			setup: func(t *testing.T, _ *Store, _ string) string {
				t.Helper()
				return testutil.WriteFile(t, t.TempDir(), "artifact", "hello cache")
			},
			check: func(t *testing.T, s *Store, key string) {
				t.Helper()
				data, hit := s.Lookup(key)
				if !hit {
					t.Fatal("expected cache hit")
				}
				if string(data) != "hello cache" {
					t.Errorf("cached content = %q, want %q", data, "hello cache")
				}
				shard := filepath.Join(s.Dir(), key[:2])
				if _, err := os.Stat(shard); err != nil {
					t.Errorf("shard directory not created: %v", err)
				}
			},
		},
		{
			name: "overwrite replaces content",
			setup: func(t *testing.T, s *Store, key string) string {
				t.Helper()
				src := testutil.WriteFile(t, t.TempDir(), "artifact", "version1")
				if err := s.Put(key, src); err != nil {
					t.Fatal(err)
				}
				return testutil.WriteFile(t, t.TempDir(), "artifact", "version2")
			},
			check: func(t *testing.T, s *Store, key string) {
				t.Helper()
				data, hit := s.Lookup(key)
				if !hit {
					t.Fatal("expected hit")
				}
				if string(data) != "version2" {
					t.Errorf("got %q, want %q", data, "version2")
				}
			},
		},
		{
			name: "missing source returns error",
			setup: func(t *testing.T, _ *Store, _ string) string {
				t.Helper()
				return "/nonexistent/file"
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			key := "ab" + strings.Repeat("0", 62)
			srcPath := tt.setup(t, s, key)
			err = s.Put(key, srcPath)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			tt.check(t, s, key)
		})
	}
}

func TestKey(t *testing.T) {
	tests := []struct {
		name     string
		a, b     []any
		wantSame bool
		wantErr  bool
	}{
		{name: "the same parts", a: []any{"hello", "world"}, b: []any{"hello", "world"}, wantSame: true},
		{name: "a part and the two either side of a separator", a: []any{[]string{"a,b"}}, b: []any{[]string{"a", "b"}}},
		{name: "two parts and their concatenation", a: []any{"ab"}, b: []any{"a", "b"}},
		{name: "a list and the parts it holds", a: []any{[]string{"a", "b"}}, b: []any{"a", "b"}},
		{
			name: "maps with their entries in any order", wantSame: true,
			a: []any{map[string]string{"a": "1", "b": "2"}}, b: []any{map[string]string{"b": "2", "a": "1"}},
		},
		{name: "a part no key can hold", a: []any{func() {}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := Key(tt.a...)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Key(%v) = %q, want an error", tt.a, a)
				}
				return
			}
			b, errB := Key(tt.b...)
			if err != nil || errB != nil || len(a) != 64 || len(b) != 64 {
				t.Fatalf("Key = %q, %v and %q, %v; want SHA-256s", a, err, b, errB)
			}
			if same := a == b; same != tt.wantSame {
				t.Errorf("Key(%v) == Key(%v): %v, want %v", tt.a, tt.b, same, tt.wantSame)
			}
		})
	}
}

func TestHashFile(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) string
		wantErr bool
		check   func(t *testing.T, hash, path string)
	}{
		{
			name: "produces 64-char hex digest",
			setup: func(t *testing.T) string {
				t.Helper()
				f := testutil.WriteFile(t, t.TempDir(), "test", "content")
				return f
			},
			check: func(t *testing.T, hash, _ string) {
				t.Helper()
				if len(hash) != 64 {
					t.Errorf("hash length = %d, want 64", len(hash))
				}
			},
		},
		{
			name: "deterministic across calls",
			setup: func(t *testing.T) string {
				t.Helper()
				f := testutil.WriteFile(t, t.TempDir(), "test", "content")
				return f
			},
			check: func(t *testing.T, hash, path string) {
				t.Helper()
				h2, err := HashFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if hash != h2 {
					t.Error("same file should produce same hash")
				}
			},
		},
		{
			name: "missing file returns error",
			setup: func(t *testing.T) string {
				t.Helper()
				return "/nonexistent/file"
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.setup(t)
			hash, err := HashFile(path)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, hash, path)
			}
		})
	}
}

func TestHashFiles(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) []string
		wantErr bool
		check   func(t *testing.T, hash string, paths []string)
	}{
		{
			name: "produces 64-char hex digest",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				f1 := testutil.WriteFile(t, dir, "a", "aaa")
				f2 := testutil.WriteFile(t, dir, "b", "bbb")
				return []string{f1, f2}
			},
			check: func(t *testing.T, hash string, _ []string) {
				t.Helper()
				if len(hash) != 64 {
					t.Errorf("hash length = %d, want 64", len(hash))
				}
			},
		},
		{
			name: "differs from single-file hash",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				f1 := testutil.WriteFile(t, dir, "a", "aaa")
				f2 := testutil.WriteFile(t, dir, "b", "bbb")
				return []string{f1, f2}
			},
			check: func(t *testing.T, hash string, paths []string) {
				t.Helper()
				hSingle, err := HashFile(paths[0])
				if err != nil {
					t.Fatal(err)
				}
				if hash == hSingle {
					t.Error("multi-file hash should differ from single-file hash")
				}
			},
		},
		{
			name: "differs when bytes move between files",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				f1 := testutil.WriteFile(t, dir, "a", "aa")
				f2 := testutil.WriteFile(t, dir, "b", "abbb")
				return []string{f1, f2}
			},
			check: func(t *testing.T, hash string, _ []string) {
				t.Helper()
				dir := t.TempDir()
				f1 := testutil.WriteFile(t, dir, "a", "aaa")
				f2 := testutil.WriteFile(t, dir, "b", "bbb")
				other, err := HashFiles([]string{f1, f2})
				if err != nil {
					t.Fatal(err)
				}
				if hash == other {
					t.Error("aa+abbb hashes the same as aaa+bbb")
				}
			},
		},
		{
			name: "differs in another order",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				return []string{testutil.WriteFile(t, dir, "a", "aaa"), testutil.WriteFile(t, dir, "b", "bbb")}
			},
			check: func(t *testing.T, hash string, paths []string) {
				t.Helper()
				other, err := HashFiles([]string{paths[1], paths[0]})
				if err != nil {
					t.Fatal(err)
				}
				if hash == other {
					t.Error("b, a hashes the same as a, b")
				}
			},
		},
		{
			name: "missing file returns error",
			setup: func(t *testing.T) []string {
				t.Helper()
				return []string{"/nonexistent"}
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths := tt.setup(t)
			hash, err := HashFiles(paths)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, hash, paths)
			}
		})
	}
}

func TestClean(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, s *Store)
		check func(t *testing.T, s *Store)
	}{
		{
			name: "removes cached entries",
			setup: func(t *testing.T, s *Store) {
				t.Helper()
				src := testutil.WriteFile(t, t.TempDir(), "f", "data")
				if err := s.Put("ab"+strings.Repeat("5", 62), src); err != nil {
					t.Fatal(err)
				}
			},
			check: func(t *testing.T, s *Store) {
				t.Helper()
				entries, _ := os.ReadDir(s.Dir())
				if len(entries) != 0 {
					t.Errorf("expected empty directory, got %d entries", len(entries))
				}
			},
		},
		{
			name:  "no-op on empty directory",
			setup: func(t *testing.T, s *Store) { t.Helper() },
			check: func(t *testing.T, s *Store) { t.Helper() },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			tt.setup(t, s)
			if err := s.Clean(); err != nil {
				t.Fatalf("Clean() error: %v", err)
			}
			tt.check(t, s)
		})
	}
}

func TestEvict(t *testing.T) {
	tests := []struct {
		name       string
		maxAge     time.Duration
		setup      func(t *testing.T, s *Store)
		wantRemove int
	}{
		{
			name:   "removes old entries",
			maxAge: time.Millisecond,
			setup: func(t *testing.T, s *Store) {
				t.Helper()
				src := testutil.WriteFile(t, t.TempDir(), "f", "data")
				key := "ab" + strings.Repeat("0", 62)
				if err := s.Put(key, src); err != nil {
					t.Fatal(err)
				}
				// Backdate the file so it appears old.
				p := s.path(key)
				old := time.Now().Add(-48 * time.Hour)
				os.Chtimes(p, old, old)
			},
			wantRemove: 1,
		},
		{
			name:   "keeps recent entries",
			maxAge: time.Hour,
			setup: func(t *testing.T, s *Store) {
				t.Helper()
				src := testutil.WriteFile(t, t.TempDir(), "f", "data")
				if err := s.Put("cd"+strings.Repeat("1", 62), src); err != nil {
					t.Fatal(err)
				}
			},
			wantRemove: 0,
		},
		{
			name:       "no-op on empty cache",
			maxAge:     time.Millisecond,
			setup:      func(t *testing.T, s *Store) { t.Helper() },
			wantRemove: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			tt.setup(t, s)
			n, err := s.Evict(tt.maxAge)
			if err != nil {
				t.Fatalf("Evict() error: %v", err)
			}
			if n != tt.wantRemove {
				t.Errorf("Evict() removed %d, want %d", n, tt.wantRemove)
			}
		})
	}
}

func TestBuildIdentity(t *testing.T) {
	a, b := BuildIdentity(), BuildIdentity()
	if a == "" || a != b {
		t.Fatalf("identity should be non-empty and stable, got %q then %q", a, b)
	}
}

func TestIdentity(t *testing.T) {
	const sum = "h1:abc="
	digest := func() string { return "digest" }
	tests := []struct {
		name string
		bi   *debug.BuildInfo
		want string
	}{
		{name: "no build info", want: "digest"},
		{
			name: "main module from the module cache",
			bi:   &debug.BuildInfo{Main: debug.Module{Path: modulePath, Version: "v0.11.0", Sum: sum}},
			want: modulePath + "@v0.11.0 " + sum,
		},
		{
			name: "main module from a working tree",
			bi:   &debug.BuildInfo{Main: debug.Module{Path: modulePath, Version: "v0.11.1-0.20261206000000-abcdef123456+dirty"}},
			want: "digest",
		},
		{
			name: "dependency",
			bi: &debug.BuildInfo{Main: debug.Module{Path: "example.com/host"}, Deps: []*debug.Module{
				{Path: "github.com/cilium/ebpf", Version: "v0.20.0", Sum: "h1:other="},
				{Path: modulePath, Version: "v0.11.0", Sum: sum},
			}},
			want: modulePath + "@v0.11.0 " + sum,
		},
		{
			name: "dependency replaced by another version",
			bi: &debug.BuildInfo{Main: debug.Module{Path: "example.com/host"}, Deps: []*debug.Module{
				{Path: modulePath, Version: "v0.11.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v0.11.2", Sum: sum}},
			}},
			want: "example.com/fork@v0.11.2 " + sum,
		},
		{
			name: "dependency replaced by a directory",
			bi: &debug.BuildInfo{Main: debug.Module{Path: "example.com/host"}, Deps: []*debug.Module{
				{Path: modulePath, Version: "v0.11.0", Sum: sum, Replace: &debug.Module{Path: "../tinybpf"}},
			}},
			want: "digest",
		},
		{
			name: "not in the build",
			bi:   &debug.BuildInfo{Main: debug.Module{Path: "example.com/host"}},
			want: "digest",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := identity(tt.bi, digest); got != tt.want {
				t.Errorf("identity() = %q, want %q", got, tt.want)
			}
		})
	}
}
