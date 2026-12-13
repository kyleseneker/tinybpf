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
	"github.com/kyleseneker/tinybpf/internal/transform/transformtest"
)

// KitchenSink builds the kitchen-sink fixture, as transformtest.KitchenSink describes it, with
// testutil.KitchenSinkSections, into an object in a temporary directory of t, and returns its path.
func KitchenSink(t *testing.T) string {
	t.Helper()
	output := filepath.Join(t.TempDir(), "kitchensink.bpf.o")
	_, err := tinybpf.Build(context.Background(), tinybpf.Config{
		Inputs:   []string{transformtest.KitchenSink(t)},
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
