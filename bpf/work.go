package bpf

// BpfWq is struct bpf_wq: a work queue in a map value, which calls a function of the program later from a kernel thread,
// where it can sleep, as C declares a struct bpf_wq field. The value's map must be a Map, whose BTF the kernel reads to
// find it, and a value holds at most one. The kfuncs bpf_wq_init, bpf_wq_set_callback, and bpf_wq_start set it up and
// start it.
type BpfWq struct {
	_ [2]uint64
}

// BpfTaskWork is struct bpf_task_work: a function call in a map value that a task makes the next time it returns to user
// space, or is interrupted, as C declares a struct bpf_task_work field. The value's map must be a Map, whose BTF the
// kernel reads to find it, and a value holds at most one. The kfuncs bpf_task_work_schedule_resume and
// bpf_task_work_schedule_signal schedule it.
type BpfTaskWork struct {
	_ uint64
}
