package bpf

import "unsafe"

// BpfTimer is struct bpf_timer: a timer in a map value that calls a function of the program later, as C declares a
// struct bpf_timer field. The value's map must be a Map, whose BTF the kernel reads to find the timer, and whose
// TimerInit and TimerSetCallback set it up. A value holds at most one.
type BpfTimer struct {
	opaque [2]uint64
}

// Clocks for TimerInit, from include/uapi/linux/time.h.
const (
	ClockRealtime  = 0
	ClockMonotonic = 1
	ClockBoottime  = 7
)

// Flags for BpfTimer.Start, from include/uapi/linux/bpf.h.
const (
	FTimerAbs    = 1 << 0 // BPF_F_TIMER_ABS: nsecs is a time of the timer's clock, not one from now
	FTimerCPUPin = 1 << 1 // BPF_F_TIMER_CPU_PIN: call the callback on the CPU that starts the timer
)

// Start starts t, which calls its callback once nsecs nanoseconds from now, as bpf_timer_start does. The callback can
// start it again. It returns 0, or a negative error.
func (t *BpfTimer) Start(nsecs, flags uint64) int64 {
	return TimerStart(unsafe.Pointer(t), nsecs, flags) //nolint:gosec // the helper takes the timer by address
}

// Cancel cancels t, and waits for its callback to finish if it is running, as bpf_timer_cancel does. It returns 1 if t
// was started, 0 if it was not, or a negative error.
func (t *BpfTimer) Cancel() int64 {
	return TimerCancel(unsafe.Pointer(t)) //nolint:gosec // as Start
}
