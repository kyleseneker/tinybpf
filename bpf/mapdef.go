package bpf

// MapDef defines a BPF map. Declare a package-level variable of this type in any package, and tinybpf emits it as a
// map in the object's .maps section, named after the variable, as a C program declares a struct with __uint
// fields in SEC(".maps"):
//
//	var counts = bpf.MapDef{Type: bpf.MapTypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1024}
//
// Pass a map to a helper by address: bpf.MapLookupElem(unsafe.Pointer(&counts), unsafe.Pointer(&key)).
type MapDef struct {
	Type       uint32 // a MapType constant
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	MapFlags   uint32
	Pinning    uint32 // PinByName pins the map in the BPF filesystem under its name
}

// Values for MapDef.Pinning, from libbpf's enum libbpf_pin_type.
const (
	PinNone   = 0
	PinByName = 1
)

// Flags for MapUpdateElem, from include/uapi/linux/bpf.h.
const (
	Any     = 0 // BPF_ANY: create the element or update it
	NoExist = 1 // BPF_NOEXIST: create the element only if it does not exist
	Exist   = 2 // BPF_EXIST: update the element only if it exists
	FLock   = 4 // BPF_F_LOCK: update an element that holds a bpf_spin_lock under the lock
)

// Flags for Map.MapFlags and MapDef.MapFlags, from include/uapi/linux/bpf.h.
const (
	FNoPrealloc = 1 << 0 // BPF_F_NO_PREALLOC: allocate elements on demand, as local storage maps require
)

// Flags for TaskStorageGet and the other local storage helpers, from include/uapi/linux/bpf.h.
const (
	LocalStorageGetFCreate = 1 << 0 // BPF_LOCAL_STORAGE_GET_F_CREATE: create the value if there is none
)

// Flags for GetStack, GetStackid, and PerfEventOutput, from include/uapi/linux/bpf.h.
const (
	FUserStack    = 1 << 8     // BPF_F_USER_STACK: the user stack rather than the kernel's
	FFastStackCmp = 1 << 9     // BPF_F_FAST_STACK_CMP: compare stacks by hash only
	FReuseStackID = 1 << 10    // BPF_F_REUSE_STACKID: replace a colliding stack
	FUserBuildID  = 1 << 11    // BPF_F_USER_BUILD_ID: build IDs and offsets rather than addresses
	FIndexMask    = 0xffffffff // BPF_F_INDEX_MASK: the CPU index bits of the flags
	FCurrentCPU   = FIndexMask // BPF_F_CURRENT_CPU: the current CPU's perf event
)

// Flags for Redirect, CloneRedirect, and the helpers that redirect to a socket, from include/uapi/linux/bpf.h.
const (
	FIngress = 1 << 0 // BPF_F_INGRESS: have the interface or socket receive the data rather than send it
)

// Flags for RedirectMap in XDP programs, from include/uapi/linux/bpf.h.
const (
	FBroadcast      = 1 << 3 // BPF_F_BROADCAST: send the packet to every interface in the map
	FExcludeIngress = 1 << 4 // BPF_F_EXCLUDE_INGRESS: with FBroadcast, leave out the interface that received the packet
)

// BpfDevmapVal is struct bpf_devmap_val, the value of a MapTypeDevmap or MapTypeDevmapHash map: an interface, and the
// xdp/devmap program that runs for what is redirected to it, if any.
type BpfDevmapVal struct {
	Ifindex uint32
	BpfProg uint32 // the program's file descriptor when user space writes the value, and its ID when it reads it
}

// BpfCpumapVal is struct bpf_cpumap_val, the value of a MapTypeCPUMap map, whose key is a CPU: how many packets can
// wait for the CPU, and the xdp/cpumap program that runs there for what is redirected to it, if any.
type BpfCpumapVal struct {
	Qsize   uint32
	BpfProg uint32 // the program's file descriptor when user space writes the value, and its ID when it reads it
}

// Flags for SkAssign in sk_lookup programs, from include/uapi/linux/bpf.h.
const (
	SkLookupFReplace     = 1 << 0 // BPF_SK_LOOKUP_F_REPLACE: replace the socket that was chosen before, if any
	SkLookupFNoReuseport = 1 << 1 // BPF_SK_LOOKUP_F_NO_REUSEPORT: use this socket, not another of its SO_REUSEPORT group
)

// Flags for RingbufOutput, RingbufSubmit, and RingbufDiscard, from include/uapi/linux/bpf.h.
const (
	RingbufNoWakeup    = 1 << 0 // BPF_RB_NO_WAKEUP: do not wake up the consumer
	RingbufForceWakeup = 1 << 1 // BPF_RB_FORCE_WAKEUP: wake up the consumer
)

// XDP program results, from enum xdp_action.
const (
	XDPAborted  = 0
	XDPDrop     = 1
	XDPPass     = 2
	XDPTx       = 3
	XDPRedirect = 4
)

// TC program results, from include/uapi/linux/pkt_cls.h.
const (
	TCActUnspec     = -1
	TCActOK         = 0
	TCActReclassify = 1
	TCActShot       = 2
	TCActPipe       = 3
	TCActStolen     = 4
	TCActQueued     = 5
	TCActRepeat     = 6
	TCActRedirect   = 7
)

// Results of tcx programs, from enum tcx_action_base in include/uapi/linux/bpf.h.
const (
	TCXNext     = -1 // go on to the hook's next program, or pass the packet if there is none
	TCXPass     = 0
	TCXDrop     = 2
	TCXRedirect = 7 // what Redirect returns
)

// Results of netkit programs, from enum netkit_action in include/uapi/linux/if_link.h.
const (
	NetkitNext     = -1 // go on to the hook's next program, or do what the device does by default if there is none
	NetkitPass     = 0
	NetkitDrop     = 2
	NetkitRedirect = 7 // what Redirect returns
)

// Results of sk_msg, sk_skb, sk_lookup, and sk_reuseport programs, from enum sk_action.
const (
	SkDrop = 0
	SkPass = 1
)

// Results of lwt_in, lwt_out, lwt_xmit, and lwt_seg6local programs, from enum bpf_ret_code.
const (
	LwtOK       = 0   // BPF_OK: go on with the packet
	LwtDrop     = 2   // BPF_DROP
	LwtRedirect = 7   // BPF_REDIRECT: what Redirect returns, and to send the packet where LwtSeg6Action has it go
	LwtReroute  = 128 // BPF_LWT_REROUTE: route the packet again, by the header that the program gave it
)

// Results of flow_dissector programs, from enum bpf_ret_code.
const (
	FlowDissectorOK       = 0   // BPF_OK: use the BpfFlowKeys that the program filled in
	FlowDissectorDrop     = 2   // BPF_DROP: the packet can't be dissected
	FlowDissectorContinue = 129 // BPF_FLOW_DISSECTOR_CONTINUE: have the kernel dissect the packet
)

// Results of netfilter programs, from include/uapi/linux/netfilter.h.
const (
	NfDrop   = 0
	NfAccept = 1
)

// Kinds of header for LwtPushEncap, from enum bpf_lwt_encap_mode.
const (
	LwtEncapSeg6       = 0
	LwtEncapSeg6Inline = 1
	LwtEncapIP         = 2
)
