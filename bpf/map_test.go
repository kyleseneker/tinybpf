//go:build !tinygo

package bpf

import (
	"errors"
	"testing"
)

// runNotBPF runs each call as a subtest, which must panic with errNotBPF, as the bpf package does outside TinyGo.
func runNotBPF(t *testing.T, tests []struct {
	name string
	call func()
}) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if err, _ := recover().(error); !errors.Is(err, errNotBPF) {
					t.Errorf("panic = %v, want errNotBPF", err)
				}
			}()
			tt.call()
		})
	}
}

func TestMapLookup(t *testing.T) {
	var m Map[uint32, uint64]
	var k uint32
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"key", func() { m.Lookup(&k) }},
		{"nil key", func() { m.Lookup(nil) }},
	})
}

func TestMapUpdate(t *testing.T) {
	var m Map[uint32, uint64]
	var k uint32
	var v uint64
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"any", func() { m.Update(&k, &v, Any) }},
		{"no exist", func() { m.Update(&k, &v, NoExist) }},
	})
}

func TestMapDelete(t *testing.T) {
	var m Map[uint32, uint64]
	var k uint32
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"key", func() { m.Delete(&k) }},
	})
}

func TestMapTaskStorageGet(t *testing.T) {
	var m Map[int32, uint64]
	var v uint64
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"create from init", func() { m.TaskStorageGet(nil, &v, LocalStorageGetFCreate) }},
		{"get without init", func() { m.TaskStorageGet(nil, nil, 0) }},
	})
}

func TestMapForEach(t *testing.T) {
	var m Map[uint32, uint64]
	var sum uint64
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"function literal", func() {
			m.ForEach(func(_ *Map[uint32, uint64], _ *uint32, value *uint64) int64 { sum += *value; return 0 })
		}},
		{"nil", func() { m.ForEach(nil) }},
	})
}

// timedValue is a map value that holds a timer, as a value with a bpf_timer field does.
type timedValue struct {
	Timer BpfTimer
	Count uint64
}

func TestMapTimerInit(t *testing.T) {
	var m Map[uint32, timedValue]
	var v timedValue
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"monotonic clock", func() { m.TimerInit(&v.Timer, ClockMonotonic) }},
	})
}

func TestMapTimerSetCallback(t *testing.T) {
	var m Map[uint32, timedValue]
	var v timedValue
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"function literal", func() {
			m.TimerSetCallback(&v.Timer, func(_ *Map[uint32, timedValue], _ *uint32, v *timedValue) int32 { v.Count++; return 0 })
		}},
	})
}
