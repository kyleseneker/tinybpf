package pipeline

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// bugHint is the hint for an error that tinybpf, not the program, causes.
const bugHint = "this is a tinybpf bug; please report it with the Go source"

// scrubAbortFromOptimized re-parses the post-opt IR, strips @abort and
// @llvm.trap calls, and replaces unreachable terminators with default returns,
// then re-serializes the result. opt re-introduces these constructs on TinyGo
// panic paths; the BPF llc backend rejects both.
func scrubAbortFromOptimized(path string, w io.Writer) error {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return diag.Wrap(diag.StageOpt, fmt.Errorf("reading the optimized IR: %w", err), "")
	}
	m, err := ir.Parse(string(data))
	if err != nil {
		return diag.Wrap(diag.StageOpt, fmt.Errorf("parsing the optimized IR: %w", err), bugHint)
	}
	if err := transform.PostOptScrub(m, w); err != nil {
		return err
	}
	out := ir.Serialize(m)
	if out == string(data) {
		return nil
	}
	if err := os.WriteFile(filepath.Clean(path), []byte(out), 0o600); err != nil { //nolint:gosec // path is the just-read post-opt IR artifact
		return diag.Wrap(diag.StageOpt, fmt.Errorf("writing the optimized IR: %w", err), "")
	}
	return nil
}
