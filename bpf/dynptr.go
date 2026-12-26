package bpf

// BpfDynptr is struct bpf_dynptr: memory of a size that only the kernel knows, such as a packet, which DynptrRead and
// DynptrWrite reach. DynptrFromMem, RingbufReserveDynptr, and kfuncs such as bpf_dynptr_from_skb set one up, in a
// variable of the program's.
type BpfDynptr struct {
	_ [2]uint64
}
