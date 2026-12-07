package transform

import (
	"slices"
	"testing"
)

func TestPreOptStages(t *testing.T) {
	want := []string{
		"module-rewrite", "struct-ops", "prog-arrays", "initializers", "extract-programs", "unsupported", "panics",
		"force-inline", "replace-alloc", "rewrite-helpers", "core", "address-arithmetic", "sections", "map-btf",
		"string-debug-info", "func-btf", "kernel-structs", "btf-names", "closed-world", "finalize",
	}
	if got := stageNames(preOptStages(Options{})); !slices.Equal(got, want) {
		t.Errorf("preOptStages = %q, want %q", got, want)
	}
}

func TestPostOptStages(t *testing.T) {
	want := []string{"map-arguments", "relax-atomics", "unreachable", "source-paths"}
	if got := stageNames(postOptStages(Options{})); !slices.Equal(got, want) {
		t.Errorf("postOptStages = %q, want %q", got, want)
	}
}

// stageNames returns the names of stages, in order.
func stageNames(stages []moduleStage) []string {
	names := make([]string, len(stages))
	for i, s := range stages {
		names[i] = s.name
	}
	return names
}
