module github.com/kyleseneker/tinybpf/examples/uprobe

go 1.26.0

require (
	github.com/cilium/ebpf v0.22.0
	github.com/kyleseneker/tinybpf v0.8.1
	golang.org/x/arch v0.33.0
)

require golang.org/x/sys v0.50.0 // indirect

replace github.com/kyleseneker/tinybpf => ../..

tool github.com/kyleseneker/tinybpf/cmd/tinybpf
