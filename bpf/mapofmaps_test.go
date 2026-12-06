//go:build !tinygo

package bpf

import "testing"

func TestMapOfMapsLookup(t *testing.T) {
	var arrays MapOfMaps[uint32, Map[uint32, uint64]]
	var defs MapOfMaps[uint64, MapDef]
	var k uint32
	var k64 uint64
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"maps of a Map type", func() { arrays.Lookup(&k) }},
		{"maps of MapDef", func() { defs.Lookup(&k64) }},
		{"nil key", func() { arrays.Lookup(nil) }},
	})
}
