package pipelinetest

import (
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestKitchenSink(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec(KitchenSink(t))
	if err != nil {
		t.Fatal(err)
	}
	testutil.Golden(t, testutil.Fixture("kitchensink.manifest"), testutil.Manifest(spec))
}
