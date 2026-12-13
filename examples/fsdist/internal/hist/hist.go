// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2020 Wenbo Zhang

// Package hist prints histograms as BCC's libbpf-tools do (see LICENSE in the example's directory).
package hist

import (
	"fmt"
	"io"
	"strings"
)

// PrintLog2 writes vals, counts in power-of-two buckets, the first of 0 to 1, to w as a histogram of unit, such as
// usecs, as libbpf-tools' print_log2_hist does: a line for each bucket up to the last that is not empty, or nothing if
// all are.
func PrintLog2(w io.Writer, vals []uint32, unit string) {
	idxMax := -1
	var valMax uint32
	for i, v := range vals {
		if v > 0 {
			idxMax = i
		}
		valMax = max(valMax, v)
	}
	if idxMax < 0 {
		return
	}
	pad, unitWidth, width, stars := 5, 19, 10, 40
	if idxMax > 32 {
		pad, unitWidth, width, stars = 15, 29, 20, 20
	}
	fmt.Fprintf(w, "%*s%-*s : count    distribution\n", pad, "", unitWidth, unit)
	for i := 0; i <= idxMax; i++ {
		low := uint64(1) << (i + 1) >> 1
		high := uint64(1)<<(i+1) - 1
		if low == high {
			low--
		}
		fmt.Fprintf(w, "%*d -> %-*d : %-8d |%s|\n", width, low, width, high, vals[i], bar(vals[i], valMax, stars))
	}
}

// bar returns the bar of val, as many stars of width as val is of valMax, padded to width with spaces, as
// libbpf-tools' print_stars does.
func bar(val, valMax uint32, width int) string {
	n := int(uint64(min(val, valMax)) * uint64(width) / uint64(valMax)) //nolint:gosec // n is at most width
	s := strings.Repeat("*", n) + strings.Repeat(" ", width-n)
	if val > valMax {
		s += "+"
	}
	return s
}
