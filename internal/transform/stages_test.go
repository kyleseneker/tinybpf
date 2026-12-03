package transform

import (
	"io"
	"testing"
)

func TestBuildModuleStagesOrder(t *testing.T) {
	tests := []struct {
		idx  int
		name string
	}{
		{0, "module-rewrite"},
		{1, "struct-ops"},
		{2, "extract-programs"},
		{3, "panics"},
		{4, "force-inline"},
		{5, "replace-alloc"},
		{6, "rewrite-helpers"},
		{7, "core"},
		{8, "sections"},
		{9, "map-btf"},
		{10, "finalize"},
	}

	stages := buildModuleStages(Options{Stdout: io.Discard})

	if len(stages) != len(tests) {
		t.Fatalf("expected %d stages, got %d", len(tests), len(stages))
	}
	for _, tt := range tests {
		if stages[tt.idx].name != tt.name {
			t.Errorf("stage %d: expected %q, got %q", tt.idx, tt.name, stages[tt.idx].name)
		}
	}
}
