package transform

import "testing"

func TestClosestHelper(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "exact match", input: "bpfMapLookupElem", want: "bpfMapLookupElem"},
		{name: "one-char typo", input: "bpfMapLookpElem", want: "bpfMapLookupElem"},
		{name: "trailing extra char", input: "bpfProbeReadUserr", want: "bpfProbeReadUser"},
		{name: "a typo in other case", input: "bpfGetCurrentPIDTGD", want: "bpfGetCurrentPidTgid"},
		{name: "two swapped pairs of letters", input: "bpfKtmieGteNs", want: "bpfKtimeGetNs"},
		{name: "too far", input: "bpfCompletelyWrong", want: ""},
		{name: "empty string", input: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := closestHelper(tt.input)
			if got != tt.want {
				t.Fatalf("closestHelper(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
