module github.com/kyleseneker/tinybpf/examples/sched_ext_counter

go 1.26.0

require (
	github.com/cilium/ebpf v0.22.0
	github.com/kyleseneker/tinybpf v0.8.1
)

require golang.org/x/sys v0.50.0 // indirect

replace github.com/kyleseneker/tinybpf => ../..

tool github.com/kyleseneker/tinybpf/cmd/tinybpf
