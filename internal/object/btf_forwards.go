package object

import "slices"

// sortForwards orders the forward declarations that end r's types by the first type that refers to each, and their
// names likewise. LLVM ends the types with one for each struct that they only point to, in the order of the structs'
// addresses in its memory, which differs from run to run.
func (r *rawBTF) sortForwards() error {
	records, err := btfRecords(r.types, r.order)
	if err != nil {
		return err
	}
	first := len(records)
	for first > 0 && records[first-1].kind == btfKindFwd {
		first--
	}
	names, err := r.forwardNames(records, first)
	if err != nil {
		return err
	}
	var sorted []int // the IDs that the declarations have, in their new order
	for _, rec := range records[:first] {
		switch rec.kind {
		case btfKindPtr, btfKindTypedef, btfKindVolatile, btfKindConst, btfKindRestrict: // no others can refer to one
			if id := int(r.order.Uint32(r.types[rec.off+8:])); id > first {
				i := slices.Index(sorted, id)
				if i < 0 {
					i, sorted = len(sorted), append(sorted, id)
				}
				r.put(rec.off+8, first+i+1)
			}
		}
	}
	for i := range records[first:] {
		if id := first + i + 1; !slices.Contains(sorted, id) {
			sorted = append(sorted, id)
		}
	}
	return r.moveForwards(records, sorted, names)
}

// forwardNames returns where the names that only the declarations have start, which are records[first:]. LLVM adds a
// name to the others when a type first has it, so these are the last, in the order of the declarations.
func (r *rawBTF) forwardNames(records []btfRecord, first int) (int, error) {
	var others uint32 // the offset of the last name of the types before
	for _, rec := range records[:first] {
		others = max(others, r.order.Uint32(r.types[rec.off:]))
		switch rec.kind {
		case btfKindStruct, btfKindUnion, btfKindEnum, btfKindEnum64, btfKindFuncProto:
			for i := range rec.vlen {
				others = max(others, r.order.Uint32(r.types[rec.off+12+i*rec.extra/rec.vlen:]))
			}
		}
	}
	start := len(r.strings)
	for _, rec := range slices.Backward(records[first:]) {
		off := r.order.Uint32(r.types[rec.off:])
		name, err := r.name(off)
		if err != nil {
			return 0, err
		}
		if off > others && int(off)+len(name)+1 == start {
			start = int(off)
		}
	}
	return start, nil
}

// moveForwards puts the declarations with the IDs in sorted, the last of records, in its order, and the names from
// the offset names on, which only they have, in the order that they then have them.
func (r *rawBTF) moveForwards(records []btfRecord, sorted []int, names int) error {
	types, strings := slices.Clone(r.types), slices.Clone(r.strings[:names])
	moved := make(map[uint32]int) // the new offset of each name, by its old
	for i, id := range sorted {
		from, to := records[id-1], records[len(records)-len(sorted)+i]
		copy(r.types[to.off:], types[from.off:from.off+12])
		off := r.order.Uint32(r.types[to.off:])
		if int(off) < names {
			continue
		}
		if _, ok := moved[off]; !ok {
			name, err := r.name(off)
			if err != nil {
				return err
			}
			moved[off] = len(strings)
			strings = append(append(strings, name...), 0)
		}
		r.put(to.off, moved[off])
	}
	copy(r.strings, strings)
	return nil
}

// put writes n, the ID of a type or the offset of a name, at off in r's types.
func (r *rawBTF) put(off, n int) {
	r.order.PutUint32(r.types[off:], uint32(n)) //nolint:gosec // BTF counts both in 32 bits
}
