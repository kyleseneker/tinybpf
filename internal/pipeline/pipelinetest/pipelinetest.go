// Package pipelinetest builds the kitchen-sink fixture into a BPF object with tinybpf.Build, for the tests of packages
// that read objects, such as the loader generator's.
package pipelinetest

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// KitchenSink builds the kitchen-sink fixture, with testutil.KitchenSinkSections, into an object in a temporary
// directory of t, and returns its path.
func KitchenSink(t *testing.T) string {
	t.Helper()
	output := filepath.Join(t.TempDir(), "kitchensink.bpf.o")
	_, err := tinybpf.Build(context.Background(), tinybpf.Config{
		Inputs:   []string{testutil.Fixture("tinygo_kitchensink.ll")},
		Output:   output,
		Programs: testutil.KitchenSinkSections,
		Cache:    new(false),
		Timeout:  time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return output
}
