package object

import (
	"bytes"
	"strings"
	"testing"
)

func TestRawBTFSortForwards(t *testing.T) {
	fwd := func(name string) btfTestType { return btfTestType{name: name, kind: btfKindFwd} }
	ptr := func(ref uint32) btfTestType { return btfTestType{kind: btfKindPtr, ref: ref} }
	typedef := func(name string, ref uint32) btfTestType {
		return btfTestType{name: name, kind: btfKindTypedef, ref: ref}
	}
	tests := []struct {
		name        string
		types, want []btfTestType
		wantErr     string
	}{
		{name: "none", types: []btfTestType{ptr(0)}, want: []btfTestType{ptr(0)}},
		{name: "in order",
			types: []btfTestType{ptr(3), ptr(4), fwd("sock"), fwd("keys")},
			want:  []btfTestType{ptr(3), ptr(4), fwd("sock"), fwd("keys")}},
		{name: "out of order",
			types: []btfTestType{ptr(5), ptr(4), ptr(6), fwd("keys"), fwd("sock"), fwd("task")},
			want:  []btfTestType{ptr(4), ptr(5), ptr(6), fwd("sock"), fwd("keys"), fwd("task")}},
		{name: "two references to one, and one of each kind that refers to one",
			types: []btfTestType{{kind: btfKindConst, ref: 8}, ptr(8), {kind: btfKindVolatile, ref: 7},
				{kind: btfKindRestrict, ref: 6}, ptr(0), fwd("a"), fwd("b"), fwd("c")},
			want: []btfTestType{{kind: btfKindConst, ref: 6}, ptr(6), {kind: btfKindVolatile, ref: 7},
				{kind: btfKindRestrict, ref: 8}, ptr(0), fwd("c"), fwd("b"), fwd("a")}},
		{name: "names that others have, the last of theirs too, stay where they are",
			types: []btfTestType{typedef("sock", 7), typedef("task", 6), {name: "s", kind: btfKindStruct, members: []string{"keys"}},
				ptr(5), fwd("keys"), fwd("task"), fwd("sock")},
			want: []btfTestType{typedef("sock", 5), typedef("task", 6), {name: "s", kind: btfKindStruct, members: []string{"keys"}},
				ptr(7), fwd("sock"), fwd("task"), fwd("keys")}},
		{name: "two of one name, and names of their own between those of others",
			types: []btfTestType{typedef("sock", 7), ptr(8), ptr(6), ptr(5), fwd("keys"), fwd("sock"), fwd("sock"), fwd("task")},
			want:  []btfTestType{typedef("sock", 5), ptr(6), ptr(7), ptr(8), fwd("sock"), fwd("task"), fwd("sock"), fwd("keys")}},
		{name: "one that nothing refers to comes last",
			types: []btfTestType{ptr(4), ptr(3), fwd("keys"), fwd("sock"), fwd("task")},
			want:  []btfTestType{ptr(3), ptr(4), fwd("sock"), fwd("keys"), fwd("task")}},
		{name: "an unknown kind", types: []btfTestType{{kind: 31}}, wantErr: "unknown kind 31"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildBTF(tt.types...)
			r, err := parseRawBTF(got)
			if err != nil {
				t.Fatal(err)
			}
			err = r.sortForwards()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("sortForwards error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if want := buildBTF(tt.want...); err != nil || !bytes.Equal(got, want) {
				t.Errorf("sortForwards = %v, and the BTF is\n%q, want\n%q", err, got, want)
			}
		})
	}
}
