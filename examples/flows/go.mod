module github.com/kyleseneker/tinybpf/examples/flows

go 1.26.0

require (
	github.com/cilium/ebpf v0.22.0
	github.com/kyleseneker/tinybpf v0.8.1
	github.com/vishvananda/netlink v1.3.1
	golang.org/x/sys v0.51.0
)

require (
	github.com/vishvananda/netns v0.0.5 // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
)

replace github.com/kyleseneker/tinybpf => ../..

tool github.com/kyleseneker/tinybpf/cmd/tinybpf
