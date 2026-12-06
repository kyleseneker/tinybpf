// Maps that the kitchen-sink program imports, as C programs include maps from a shared header.

//go:build tinygo

package shared

import "github.com/kyleseneker/tinybpf/bpf"

// Hits counts the programs' runs; the object names it Hits, after the variable.
var Hits = bpf.Map[uint32, uint64]{Type: bpf.MapTypeArray, MaxEntries: 1}
