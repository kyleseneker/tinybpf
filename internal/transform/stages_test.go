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
		{2, "prog-arrays"},
		{3, "initializers"},
		{4, "extract-programs"},
		{5, "unsupported"},
		{6, "panics"},
		{7, "force-inline"},
		{8, "replace-alloc"},
		{9, "rewrite-helpers"},
		{10, "core"},
		{11, "address-arithmetic"},
		{12, "sections"},
		{13, "map-btf"},
		{14, "closed-world"},
		{15, "finalize"},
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
