package transform

import (
	"errors"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// unsupportedIR is a program whose body is BODY, with LIB in place of a library function's definition.
const unsupportedIR = `@"main$string" = internal unnamed_addr constant [4 x i8] c"bash", align 1
@"reflect/types.type:basic:uint32" = linkonce_odr constant { i8, ptr } { i8 7, ptr null }, align 8
@counts = global ptr null
@os.Args = global { ptr, i64, i64 } zeroinitializer
@crc32.IEEETable = global ptr null

define i32 @prog(ptr %ctx) !dbg !10 {
entry:
BODY
  ret i32 0
}

LIB

declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)

!1 = !DIFile(filename: "probe.go", directory: "/src")
!2 = !DIFile(filename: "number.go", directory: "/go/src/strconv")
!10 = distinct !DISubprogram(name: "main.prog", scope: !1, file: !1, line: 17, spFlags: DISPFlagDefinition)
!11 = !DILocation(line: 18, scope: !10)
!12 = !DILocation(line: 19, scope: !10)
!13 = !DILocation(line: 20, scope: !10)
!14 = !DILocation(line: 0, scope: !10)
!15 = !DILocalVariable(name: "s", scope: !10, file: !1, line: 18)
!30 = distinct !DISubprogram(name: "strconv.Itoa", scope: !2, file: !2, line: 214, spFlags: DISPFlagDefinition)
!31 = !DILocation(line: 215, scope: !30)
`

// itoaLib is a library function that calls a function of an internal package, which the module does not define.
const itoaLib = `define internal { ptr, i64 } @strconv.Itoa(i64 %n, ptr %context) !dbg !30 {
entry:
  %r = call { ptr, i64 } @"internal/strconv.Itoa"(i64 %n, ptr undef), !dbg !31
  ret { ptr, i64 } %r
}`

func TestUnsupportedModule(t *testing.T) {
	tests := []struct {
		name string
		body string
		lib  string
		want []string
	}{
		{
			name: "Go map",
			body: "  %m = call ptr @runtime.hashmapMakeGeneric(i64 4, i64 8, i64 0, ptr null, ptr null, " +
				"ptr @runtime.hash32, ptr null, ptr @runtime.memequal, ptr undef), !dbg !11",
			want: []string{"Go maps are not supported in BPF programs (probe.go:18)"},
		},
		{
			name: "each use is reported",
			body: "  %a = call { ptr, i64, i64 } @runtime.sliceAppend(ptr null, ptr null, i64 0, i64 0, i64 1, i64 8, ptr undef), !dbg !12\n" +
				"  %b = call { ptr, i64, i64 } @runtime.sliceAppend(ptr null, ptr null, i64 0, i64 0, i64 1, i64 8, ptr undef), !dbg !11",
			want: []string{
				"append is not supported in BPF programs (probe.go:18)",
				"append is not supported in BPF programs (probe.go:19)",
			},
		},
		{
			name: "defer at its own line, not its frame's setup and run",
			body: "  call void @runtime.setupDeferFrame(ptr null, ptr null, ptr undef), !dbg !11\n" +
				"  %defer.next = load ptr, ptr null, align 8, !dbg !13\n" +
				"  call void @runtime.destroyDeferFrame(ptr null, ptr undef), !dbg !12",
			want: []string{"defer is not supported in BPF programs (probe.go:20)"},
		},
		{
			name: "defer frame without the defer's line",
			body: "  call void @runtime.setupDeferFrame(ptr null, ptr null, ptr undef), !dbg !11",
			want: []string{"defer is not supported in BPF programs (probe.go:18)"},
		},
		{
			name: "panic path, which the panics pass rewrites",
			body: "  br label %ok\npanic:\n  call void @runtime.lookupPanic(ptr undef), !dbg !11\n  unreachable\nok:",
		},
		{
			name: "allocation of a constant size, which replace-alloc rewrites",
			body: "  %a = call align 8 ptr @runtime.alloc(i64 16, ptr null, ptr undef), !dbg !11",
		},
		{
			name: "allocation of size zero, which replace-alloc rewrites",
			body: "  %a = call align 1 ptr @runtime.alloc_zero(i64 0, ptr inttoptr (i64 3 to ptr), ptr undef), !dbg !11",
		},
		{
			name: "allocation of a size known only at run time",
			body: "  %n = load i64, ptr @counts, align 8\n  %a = call align 8 ptr @runtime.alloc(i64 %n, ptr null, ptr undef), !dbg !11",
			want: []string{"make or new of a size known only at run time is not supported in BPF programs (probe.go:18)"},
		},
		{
			name: "library function, reported at the program's call",
			body: "  %r = call { ptr, i64 } @strconv.Itoa(i64 0, ptr undef), !dbg !12",
			lib:  itoaLib,
			want: []string{"strconv.Itoa is not supported in BPF programs: it needs " +
				"internal/strconv.Itoa at number.go:215 (probe.go:19)"},
		},
		{
			name: "library function no program calls, reported only without others",
			body: "  %m = call i64 @runtime.nanotime(ptr undef), !dbg !11",
			lib:  itoaLib,
			want: []string{"runtime.nanotime is not supported in BPF programs (probe.go:18)"},
		},
		{
			name: "library function that the program calls where there is no line, reported with others",
			body: "  %r = call { ptr, i64 } @strconv.Itoa(i64 0, ptr undef)\n  %m = call i64 @runtime.nanotime(ptr undef), !dbg !11",
			lib:  itoaLib,
			want: []string{"runtime.nanotime is not supported in BPF programs (probe.go:18)",
				"strconv.Itoa is not supported in BPF programs: it needs internal/strconv.Itoa at number.go:215"},
		},
		{
			name: "library function no program calls",
			lib:  itoaLib,
			want: []string{"strconv.Itoa is not supported in BPF programs: it needs " +
				"internal/strconv.Itoa at number.go:215"},
		},
		{
			name: "type descriptor",
			body: `  %t = icmp eq ptr %ctx, @"reflect/types.type:basic:uint32", !dbg !11`,
			want: []string{"interfaces are not supported in BPF programs (probe.go:18)"},
		},
		{
			name: "string constant and intrinsic",
			body: `  call void @llvm.memset.p0.i64(ptr @"main$string", i8 0, i64 4, i1 false), !dbg !11`,
		},
		{
			name: "line 0 takes the nearest line",
			body: "  %x = load ptr, ptr @counts, align 8, !dbg !12\n" +
				"  %y = call { i1, i64, i32 } @runtime.stringNext(ptr %x, i64 1, ptr null, ptr undef), !dbg !14",
			want: []string{"ranging over a string is not supported in BPF programs (probe.go:19)"},
		},
		{
			name: "block at line 0 takes the last line of the block before",
			body: "  %x = load ptr, ptr @counts, align 8, !dbg !11\n" +
				"    #dbg_value(ptr %x, !15, !DIExpression(), !12)\n" +
				"  br label %loop, !dbg !14\nloop:\n" +
				"  %y = call { i1, i64, i32 } @runtime.stringNext(ptr %x, i64 1, ptr null, ptr undef), !dbg !14",
			want: []string{"ranging over a string is not supported in BPF programs (probe.go:19)"},
		},
		{
			name: "blocks before without a line are passed over",
			body: "  br label %a, !dbg !12\na:\n  br label %loop, !dbg !14\nloop:\n" +
				"  %y = call { i1, i64, i32 } @runtime.stringNext(ptr null, i64 1, ptr null, ptr undef), !dbg !14",
			want: []string{"ranging over a string is not supported in BPF programs (probe.go:19)"},
		},
		{
			name: "no line in the function",
			body: "  br label %loop\nloop:\n" +
				"  %y = call { i1, i64, i32 } @runtime.stringNext(ptr null, i64 1, ptr null, ptr undef), !dbg !14",
			want: []string{"ranging over a string is not supported in BPF programs"},
		},
		{
			name: "variable set when the program starts",
			body: "  %x = load ptr, ptr @os.Args, align 8, !dbg !12",
			want: []string{"os.Args, which is set when the program starts, is not supported in BPF programs (probe.go:19)"},
		},
		{
			name: "variable that may be set when the program starts",
			body: "  %x = load ptr, ptr @crc32.IEEETable, align 8, !dbg !12",
			want: []string{"crc32.IEEETable, which may be set when the program starts, is not supported in BPF programs (probe.go:19)"},
		},
		{
			name: "runtime function tinybpf does not know",
			body: "  %t = call i64 @runtime.nanotime(ptr undef), !dbg !11",
			want: []string{"runtime.nanotime is not supported in BPF programs (probe.go:18)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(strings.NewReplacer("BODY", tt.body, "LIB", tt.lib).Replace(unsupportedIR))
			if err != nil {
				t.Fatal(err)
			}
			err = unsupportedModule(m, map[string]bool{"os.Args": true, "crc32.IEEETable": false})
			var got []string
			var derrs *diag.Errors
			if errors.As(err, &derrs) {
				for _, e := range derrs.Errs {
					got = append(got, e.Error())
				}
			} else if err != nil {
				t.Fatalf("unsupportedModule error = %v, want a diag.Errors", err)
			}
			if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Errorf("unsupportedModule errors:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

func TestConstructOf(t *testing.T) {
	tests := []struct {
		sym  string
		want string
	}{
		{"runtime.hashmapBinaryGet", "Go maps are not supported in BPF programs"},
		{"runtime.stringConcat", "concatenating strings is not supported in BPF programs"},
		{"runtime.stringFromBytes", "a string that copies a number of bytes known only at run time is not supported in BPF programs"},
		{"runtime.printuint64", "print and println are not supported in BPF programs"},
		{"runtime.chanRecv", "channels are not supported in BPF programs"},
		{"reflect/types.type:named:main.sq", "interfaces are not supported in BPF programs"},
		{"internal/strconv.Itoa", "internal/strconv.Itoa is not supported in BPF programs"},
	}
	for _, tt := range tests {
		t.Run(tt.sym, func(t *testing.T) {
			if got := constructOf(tt.sym).sentence(); got != tt.want {
				t.Errorf("constructOf(%q).sentence() = %q, want %q", tt.sym, got, tt.want)
			}
		})
	}
}

func TestCompareLocs(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"probe.go:9", "probe.go:10", -1},
		{"probe.go:10", "probe.go:9", 1},
		{"a.go:20", "b.go:1", -1},
		{"probe.go:3", "probe.go:3", 0},
		{"", "probe.go:3", 1},
		{"probe.go:3", "", -1},
	}
	for _, tt := range tests {
		t.Run(tt.a+"|"+tt.b, func(t *testing.T) {
			got := compareLocs(tt.a, tt.b)
			if got < 0 && tt.want >= 0 || got > 0 && tt.want <= 0 || got == 0 && tt.want != 0 {
				t.Errorf("compareLocs(%q, %q) = %d, want the sign of %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}
