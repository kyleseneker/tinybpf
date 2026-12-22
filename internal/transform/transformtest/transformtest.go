// Package transformtest gives tests the kitchen-sink fixture, TinyGo's IR, as tinybpf build's compile step makes it:
// described by its Go source.
package transformtest

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/gosrc"
	"github.com/kyleseneker/tinybpf/internal/testutil"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// KitchenSink returns the path, in a temporary directory of tb, of the kitchen-sink fixture as transform.Describe
// describes it from the kitchen sink's source.
func KitchenSink(tb testing.TB) string {
	tb.Helper()
	ir, err := describedKitchenSink()
	if err != nil {
		tb.Fatal(err)
	}
	path := filepath.Join(tb.TempDir(), "tinygo_kitchensink.ll")
	if err := os.WriteFile(path, ir, 0o600); err != nil {
		tb.Fatal(err)
	}
	return path
}

// describedKitchenSink describes the kitchen-sink fixture once a test binary, as type-checking its source takes a
// second.
var describedKitchenSink = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "transformtest-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	fixture, err := os.ReadFile(testutil.Fixture("tinygo_kitchensink.ll"))
	if err != nil {
		return nil, err
	}
	// make fixtures compiles the source at /src, where its container mounts the repository.
	fixture = bytes.ReplaceAll(fixture, []byte(`directory: "/src/`), []byte(`directory: "`+testutil.Root+`/`))
	path := filepath.Join(dir, "tinygo_kitchensink.ll")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		return nil, err
	}
	arch, err := tripleArch(string(fixture))
	if err != nil {
		return nil, err
	}
	prog, err := gosrc.Load(context.Background(), testutil.Root, "./testdata/kitchensink",
		[]string{"GOOS=linux", "GOARCH=" + arch, "GOWORK=off"}, []string{"tinygo"})
	if err != nil {
		return nil, err
	}
	if err := transform.Describe(path, arch, prog); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
})

// KitchenSinkArch returns the GOARCH that TinyGo built the kitchen-sink fixture for, which make fixtures sets to amd64
// and compat to each lane's architecture, from its target triple.
func KitchenSinkArch(tb testing.TB) string {
	tb.Helper()
	arch, err := tripleArch(testutil.ReadFixture(tb, "tinygo_kitchensink.ll"))
	if err != nil {
		tb.Fatal(err)
	}
	return arch
}

// tripleArch returns the GOARCH of ir, TinyGo's IR for Linux on amd64 or arm64, by its target triple.
func tripleArch(ir string) (string, error) {
	switch {
	case strings.Contains(ir, `target triple = "x86_64-`):
		return "amd64", nil
	case strings.Contains(ir, `target triple = "aarch64-`):
		return "arm64", nil
	}
	return "", errors.New("the IR is for neither amd64 nor arm64")
}
