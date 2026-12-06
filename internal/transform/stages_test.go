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
		{3, "extract-programs"},
		{4, "unsupported"},
		{5, "panics"},
		{6, "force-inline"},
		{7, "replace-alloc"},
		{8, "rewrite-helpers"},
		{9, "core"},
		{10, "address-arithmetic"},
		{11, "sections"},
		{12, "map-btf"},
		{13, "finalize"},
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
