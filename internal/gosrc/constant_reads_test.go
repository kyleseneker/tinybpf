package gosrc

import (
	"context"
	"fmt"
	"go/types"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestConstantReads(t *testing.T) {
	const decls = `package main

import "unsafe"

type task struct {
	Pid    int32
	Comm   [16]byte
	Signal struct{ Flags uint32 }
	Parent *task
}

var (
	symbol byte
	first  = task{Pid: 1}
	saved  = &first
	table  [2]task
	k      uint32
)

func barrier(t *task) *task { return t }

func generic[T uint32 | uint64](t T) uint32 {
	return uint32((*task)(unsafe.Add(unsafe.Pointer(&symbol), T(uint64(8))+T(unsafe.Sizeof(t)))).Pid)
}

type box[T any] struct {
	Values [4]T
	Next   struct{ Value T }
}

func boxed[T any]() T { return (*box[T])(unsafe.Pointer(&symbol)).Next.Value }

func sizes[T any]() uintptr {
	b := (*box[T])(unsafe.Pointer(&symbol))
	return unsafe.Sizeof(b.Next.Value) + unsafe.Alignof(b.Values[k&3])
}

func (t *task) self() *task { return t }

func main() {
	t, p, n := (*task)(unsafe.Pointer(&symbol)), unsafe.Pointer(&symbol), uintptr(8)
	either, slice := t, []task{{}}
	if k > 1 {
		either = &slice[0]
	}
	_, _, _, _, _ = t, p, n, either, slice
	EXPR
}
`
	tests := []struct {
		name string
		expr string
		want []string // the variable and column of each access
	}{
		{"a variable that holds the address", "k = uint32(t.Pid)", []string{"symbol 15"}},
		{"a conversion of the address", "k = uint32((*task)(unsafe.Pointer(&symbol)).Pid)", []string{"symbol 46"}},
		{"a conversion of a variable", "k = uint32((*task)(p).Pid)", []string{"symbol 24"}},
		{"a field's address", "v := &t.Comm; k = uint32(v[2])", []string{"symbol 10"}},
		{"a field of a field", "k = t.Signal.Flags", []string{"symbol 8", "symbol 15"}},
		{"what a field points to", "k = uint32(t.Parent.Pid)", []string{"symbol 15"}},
		{"arithmetic on an integer", "k = uint32((*task)(unsafe.Pointer(uintptr(p) + n)).Pid)", []string{"symbol 53"}},
		{"unsafe.Add", "k = uint32((*task)(unsafe.Add(p, 8)).Pid)", []string{"symbol 39"}},
		{"unsafe.Add of a length computed from constants", "n -= 8; m := -int32(n); k = uint32((*task)(unsafe.Add(p, uintptr(m))).Pid)", []string{"symbol 72"}},
		{"unsafe.Add of a length that min and max choose", "k = uint32((*task)(unsafe.Add(p, max(min(n, 4), 2))).Pid)", nil},
		{"an assertion of the address's type", "k = uint32(any(t).(*task).Pid)", []string{"symbol 28"}},
		{"an assertion that may fail", "if t, ok := any(t).(*task); ok { k = uint32(t.Pid) }", nil},
		{"a method called through an interface", "k = uint32(interface{ self() *task }(t).self().Pid)", nil},
		{"unsafe.Add of a length computed from itself many times", strings.Repeat("n += n; ", 60) + "k = uint32((*task)(unsafe.Add(p, n)).Pid)",
			[]string{"symbol 519"}},
		{"an instance of a generic function", "k = generic(k)", []string{"symbol 95"}},
		{"two instances of a generic function", "k = generic(k) + generic(uint64(k))", []string{"symbol 95"}},
		{"an instance of a generic type", "k = boxed[uint32]()", []string{"symbol 67", "symbol 72"}},
		{"the sizes of the fields of an instance of a generic type", "k = uint32(sizes[uint32]())", nil},
		{"a field that nothing uses", "_ = t.Pid", nil},
		{"a field that is an index of an element that nothing uses", "_ = table[t.Pid]", []string{"symbol 14"}},
		{"an element of a slice of an array", "k = uint32(table[:][1].Pid)", []string{"table 25"}},
		{"unsafe.Add of a length computed from a variable", "k = uint32((*task)(unsafe.Add(p, uint32(n)+k)).Pid)", nil},
		{"unsafe.Add of the length of a string and a slice at the address",
			"k = uint32((*task)(unsafe.Add(p, len(unsafe.String(&symbol, 4))+cap(unsafe.Slice(&symbol, 4)))).Pid)", []string{"symbol 98"}},
		{"unsafe.Add of the length of the lower of two strings",
			"k = uint32((*task)(unsafe.Add(p, len(min(unsafe.String(&symbol, 1), unsafe.String(&symbol, 2))))).Pid)", nil},
		{"unsafe.Add of the length of two strings", `s := "a"; s += "b"; k = uint32((*task)(unsafe.Add(p, len(s))).Pid)`, nil},
		{"unsafe.Add of the length of a string converted from bytes", "k = uint32((*task)(unsafe.Add(p, len(string((*[4]byte)(p)[:])))).Pid)", nil},
		{"unsafe.Add of a number of bytes copied", `k = uint32((*task)(unsafe.Add(p, copy((*[4]byte)(p)[:], "a"))).Pid)`, nil},
		{"unsafe.Add of a byte of a constant string", `k = uint32((*task)(unsafe.Add(p, "\x08"[0])).Pid)`, nil},
		{"unsafe.Add of a byte of the variable", "k = uint32((*task)(unsafe.Add(p, string((*[1]byte)(p)[:])[0])).Pid)", nil},
		{"unsafe.Add of a variable length", "k = uint32((*task)(unsafe.Add(p, k)).Pid)", nil},
		{"the variable itself", "k = uint32(first.Pid)", []string{"first 19"}},
		{"a variable that holds a pointer", "k = uint32(saved.Pid)", nil},
		{"a function's result", "k = uint32(barrier(t).Pid)", nil},
		{"one of two addresses", "k = uint32(either.Pid)", nil},
		{"the length of a field", "k = uint32(len(t.Comm))", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			testutil.WriteFile(t, dir, "go.mod", "module m\n\ngo 1.26\n")
			testutil.WriteFile(t, dir, "main.go", strings.Replace(decls, "EXPR", tt.expr, 1))
			p, err := Load(context.Background(), dir, ".", []string{"GOOS=linux", "GOARCH=amd64", "GOWORK=off"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range p.ConstantReads {
				got = append(got, fmt.Sprintf("%s %d", r.Var.Name(), r.Pos.Column))
				if _, ok := r.Struct.Underlying().(*types.Struct); !ok {
					t.Errorf("the type accessed at %s is %s, want a struct", r.Pos, r.Struct)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("constant reads = %q, want %q", got, tt.want)
			}
		})
	}
}
