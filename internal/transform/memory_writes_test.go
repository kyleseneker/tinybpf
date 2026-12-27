package transform

import (
	"maps"
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// memoryWritesIR has functions and declarations that write memory, and some that do not.
const memoryWritesIR = `@total = global i64 0, align 8

define i32 @prog(ptr %p, i64 %n, i1 %c) {
entry:
  %v = load i64, ptr %p, align 8
  %swapped = call i64 @llvm.bswap.i64(i64 %v)
  br i1 %c, label %stores, label %reads
stores:
  store i64 %n, ptr %p, align 8
  br label %end
reads:
  %w = load i64, ptr %p, align 8
  br label %end
end:
  %x = phi i64 [ %v, %stores ], [ %w, %reads ]
  ret i32 0
}

define i64 @swaps(ptr %p) {
entry:
  %v = load i64, ptr %p, align 8
  %swapped = call i64 @llvm.bswap.i64(i64 %v)
  ret i64 %swapped
}

define i64 @clears(ptr %p) {
entry:
  call void @llvm.memset.p0.i64(ptr %p, i8 0, i64 8, i1 false)
  ret i64 0
}

define i64 @adds(ptr %p) {
entry:
  %old = atomicrmw add ptr %p, i64 1 monotonic, align 8
  ret i64 %old
}

define ptr @next(ptr %p) {
entry:
  %q = getelementptr i8, ptr %p, i64 8
  ret ptr %q
}

declare i64 @llvm.bswap.i64(i64) #0
declare i64 @llvm.umin.i64(i64, i64) nounwind memory(none)
declare void @llvm.assume(i1) #1
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1) #2
declare void @llvm.lifetime.end.p0(ptr) #3
declare ptr @llvm.stacksave.p0() #4
declare i64 @llvm.unknown()
declare i64 @main.bpfKtimeGetNs(ptr) #0

attributes #0 = { nounwind willreturn memory(none) }
attributes #1 = { nounwind willreturn memory(inaccessiblemem: write) }
attributes #2 = { nounwind willreturn memory(argmem: write) }
attributes #3 = { nounwind willreturn memory(argmem: readwrite) }
attributes #4 = { nounwind willreturn }
`

func TestPureIntrinsics(t *testing.T) {
	got := slices.Sorted(maps.Keys(pureIntrinsics(mustParse(t, memoryWritesIR))))
	if want := []string{"llvm.assume", "llvm.bswap.i64", "llvm.umin.i64"}; !slices.Equal(got, want) {
		t.Errorf("pureIntrinsics() = %q, want %q", got, want)
	}
}

func TestWritesNoMemory(t *testing.T) {
	tests := []struct {
		attrs string
		want  bool
	}{
		{"nounwind memory(none)", true},
		{"memory(read)", true},
		{"memory(argmem: read)", true},
		{"cold noreturn nounwind memory(inaccessiblemem: write)", true},
		{"memory(argmem: read, inaccessiblemem: readwrite)", true},
		{"memory(read, inaccessiblemem: none, target_mem0: none)", true},
		{"memory(write)", false},
		{"memory(readwrite, inaccessiblemem: none)", false},
		{"memory(argmem: write)", false},
		{"memory(inaccessiblemem: write, argmem: readwrite)", false},
		{"nounwind willreturn", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.attrs, func(t *testing.T) {
			if got := writesNoMemory(tt.attrs); got != tt.want {
				t.Errorf("writesNoMemory(%q) = %v, want %v", tt.attrs, got, tt.want)
			}
		})
	}
}

func TestOnlyReads(t *testing.T) {
	w := newMemoryWrites(mustParse(t, memoryWritesIR))
	tests := []struct {
		name string
		want bool
	}{
		{"runtime.stringEqual", true},
		{"swaps", true},
		{"clears", false},
		{"adds", false},
		{"next", false}, // it returns a pointer
		{"prog", false},
		{"main.bpfKtimeGetNs", false}, // it has no body
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := w.onlyReads(tt.name); got != tt.want {
				t.Errorf("onlyReads(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestBetween(t *testing.T) {
	m := mustParse(t, memoryWritesIR)
	fn, w := m.Functions[0], newMemoryWrites(m)
	at := func(name string) use {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.SSAName == name {
					return use{block, inst}
				}
			}
		}
		t.Fatalf("no %s", name)
		return use{}
	}
	tests := []struct {
		name, from, to string
		want           bool
	}{
		{"an intrinsic that writes nothing in the block", "%v", "%w", false},
		{"a store in one of the blocks between", "%v", "%x", true},
		{"nothing", "%v", "%swapped", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := w.between(fn, at(tt.from), at(tt.to)); got != tt.want {
				t.Errorf("between(%s, %s) = %v, want %v", tt.from, tt.to, got, tt.want)
			}
		})
	}
}

func TestMayWrite(t *testing.T) {
	w := newMemoryWrites(mustParse(t, memoryWritesIR))
	tests := []struct {
		inst string
		want bool
	}{
		{"store i64 0, ptr %p, align 8", true},
		{"%old = atomicrmw add ptr %p, i64 1 monotonic, align 8", true},
		{"%v = load i64, ptr %p, align 8", false},
		{"%v = add i64 %n, 1", false},
		{"%v = call i64 @llvm.bswap.i64(i64 %n)", false},
		{"call void @llvm.assume(i1 %c)", false},
		{"call void @llvm.memset.p0.i64(ptr %p, i8 0, i64 8, i1 false)", true},
		{"call void @llvm.lifetime.end.p0(ptr %p)", true},
		{"%v = call i64 @llvm.unknown()", true},
		{"%v = call i64 @swaps(ptr %p)", false},
		{"%v = call i64 @clears(ptr %p)", true},
		{"%v = call i64 @main.bpfKtimeGetNs(ptr undef)", true},
		{"%v = call i64 inttoptr (i64 5 to ptr)()", true},
		{"%s = call { ptr, i64 } @runtime.stringFromBytes(ptr %p, i64 %n, i64 %n, ptr undef)", false},
	}
	for _, tt := range tests {
		t.Run(tt.inst, func(t *testing.T) {
			if got := w.mayWrite(ir.ParseInstruction(tt.inst)); got != tt.want {
				t.Errorf("mayWrite(%s) = %v, want %v", tt.inst, got, tt.want)
			}
		})
	}
}
