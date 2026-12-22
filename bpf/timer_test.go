//go:build !tinygo

package bpf

import "testing"

func TestBpfTimerStart(t *testing.T) {
	var timer BpfTimer
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"from now", func() { timer.Start(1000, 0) }},
		{"at a time", func() { timer.Start(1000, FTimerAbs) }},
	})
}

func TestBpfTimerCancel(t *testing.T) {
	var timer BpfTimer
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"timer", func() { timer.Cancel() }},
	})
}
