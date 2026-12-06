//go:build linux

package loader

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// tcHook is the clsact qdisc and filters the programs are attached with.
type tcHook struct {
	qdisc       *netlink.GenericQdisc
	filters     []*netlink.BpfFilter
	hookCreated bool
}

// LoadAndAttach loads the collection from objectPath with cfg, and attaches obi_ingress_flow_parse to the ingress
// hook of the interface with index ifindex and obi_egress_flow_parse to its egress hook, or one of them as cfg's
// Ingress and Egress choose: a clsact qdisc, created unless the interface already has one, and a direct-action BPF
// filter on each hook.
func LoadAndAttach(objectPath string, ifindex int, cfg Config) (*Loaded, error) {
	objs, err := LoadWith(objectPath, cfg.configure)
	if err != nil {
		return nil, err
	}
	l := &Loaded{Objects: objs}
	l.qdisc = &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: ifindex,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	switch err := netlink.QdiscAdd(l.qdisc); {
	case err == nil:
		l.hookCreated = true
	case errors.Is(err, unix.EEXIST):
		// Another program or user created it; leave it in place on Close.
	default:
		l.Close()
		return nil, fmt.Errorf("create clsact qdisc: %w", err)
	}
	for _, h := range []struct {
		name   string
		parent uint32
		prog   *ebpf.Program
		on     bool
	}{
		{"obi_ingress_flow_parse", netlink.HANDLE_MIN_INGRESS, objs.ObiIngressFlowParse, cfg.Ingress},
		{"obi_egress_flow_parse", netlink.HANDLE_MIN_EGRESS, objs.ObiEgressFlowParse, cfg.Egress},
	} {
		if !h.on {
			continue
		}
		filter := &netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: ifindex,
				Parent:    h.parent,
				Handle:    1,
				Protocol:  unix.ETH_P_ALL,
				Priority:  1,
			},
			Fd:           h.prog.FD(),
			Name:         h.name,
			DirectAction: true,
		}
		if err := netlink.FilterAdd(filter); err != nil {
			l.Close()
			return nil, fmt.Errorf("attach %s: %w", h.name, err)
		}
		l.filters = append(l.filters, filter)
	}
	return l, nil
}

// configure sizes the maps userspace sizes and sets the programs' variables, as OBI does.
func (c Config) configure(specs *Specs) error {
	specs.AggregatedFlows.MaxEntries = c.CacheMaxFlows
	specs.FlowDirections.MaxEntries = c.CacheMaxFlows
	specs.ConnInitiators.MaxEntries = c.CacheMaxFlows
	if err := specs.Sampling.Set(c.Sampling); err != nil {
		return err
	}
	if err := specs.TraceMessages.Set(boolByte(c.TraceMessages)); err != nil {
		return err
	}
	return specs.PortGuessing.Set(boolByte(c.PortGuessing))
}

// boolByte returns 1 for true and 0 for false, as a C u8 flag holds them.
func boolByte(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// detach removes the filters, and the qdisc if LoadAndAttach created it.
func (h *tcHook) detach() {
	for _, f := range h.filters {
		_ = netlink.FilterDel(f)
	}
	if h.hookCreated {
		_ = netlink.QdiscDel(h.qdisc)
	}
}
