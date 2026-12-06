package transform

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// addressArithmeticMeta is the debug information of the function each TestAddressArithmeticModule case defines.
const addressArithmeticMeta = `
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}

!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: "f.go", directory: "/src")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !{})
!4 = distinct !DISubprogram(name: "f", scope: !1, file: !1, line: 1, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 2, column: 1, scope: !4)
`

func TestAddressArithmeticModule(t *testing.T) {
	tests := []struct {
		name         string
		fn           string
		want         []string
		notWant      []string
		wantModified bool
	}{
		{
			name: "bounds check and load of a packet byte",
			fn: `define i8 @f(ptr %ctx, i64 %data, i64 %i) !dbg !4 {
entry:
  %end32 = load i32, ptr %ctx, align 4
  %end = zext i32 %end32 to i64
  %len = sub i64 %end, %data
  %0 = add i64 %data, %i, !dbg !5
  %1 = add i64 %0, 1
  %2 = icmp ugt i64 %1, %end
  br i1 %2, label %out, label %in

in:
  %3 = add i64 %data, %i
  %4 = inttoptr i64 %3 to ptr
  %5 = load i8, ptr %4, align 1
  ret i8 %5

out:
  ret i8 0
}`,
			want: []string{
				"entry:\n  %ptr.data = inttoptr i64 %data to ptr\n",
				"  %end = zext i32 %end32 to i64\n  %ptr.end = inttoptr i64 %end to ptr\n",
				"  %ptr.0 = getelementptr i8, ptr %ptr.data, i64 %i, !dbg !5\n  %0 = ptrtoint ptr %ptr.0 to i64, !dbg !5\n",
				"  %ptr.1 = getelementptr i8, ptr %ptr.0, i64 1\n",
				"  %2 = icmp ugt ptr %ptr.1, %ptr.end\n",
				"  %4 = getelementptr i8, ptr %ptr.3, i64 0\n",
				// The difference of two addresses is no address.
				"  %len = sub i64 %end, %data\n",
			},
			notWant:      []string{"inttoptr i64 %3", "icmp ugt i64"},
			wantModified: true,
		},
		{
			name: "address carried around a loop",
			fn: `define void @f(i64 %data, i64 %end) !dbg !4 {
entry:
  br label %loop

loop:
  %p = phi i64 [ %data, %entry ], [ %next, %loop ]
  %n = phi i32 [ 0, %entry ], [ %m, %loop ]
  %q = inttoptr i64 %p to ptr
  %len = load i8, ptr %q, align 1
  %wide = zext i8 %len to i64
  %next = add i64 %p, %wide
  %m = add i32 %n, 1
  %more = icmp ult i64 %next, %end
  br i1 %more, label %loop, label %done

done:
  ret void
}`,
			want: []string{
				"entry:\n  %ptr.data = inttoptr i64 %data to ptr\n  %ptr.end = inttoptr i64 %end to ptr\n",
				"  %n = phi i32 [ 0, %entry ], [ %m, %loop ]\n  %ptr.p = inttoptr i64 %p to ptr\n",
				"  %ptr.next = getelementptr i8, ptr %ptr.p, i64 %wide\n",
				"  %more = icmp ult ptr %ptr.next, %ptr.end\n",
				"  %m = add i32 %n, 1\n",
			},
			wantModified: true,
		},
		{
			name: "field of a pointer converted to a uintptr",
			fn: `define i32 @f(ptr %s) !dbg !4 {
entry:
  %base = ptrtoint ptr %s to i64
  %field = add i64 %base, 4
  %fp = inttoptr i64 %field to ptr
  %v = load i32, ptr %fp, align 4
  ret i32 %v
}`,
			want: []string{
				"  %ptr.field = getelementptr i8, ptr %s, i64 4\n",
				"  %fp = getelementptr i8, ptr %ptr.field, i64 0\n",
			},
			notWant:      []string{"%ptr.base"},
			wantModified: true,
		},
		{
			name: "constant subtracted from an address",
			fn: `define i8 @f(i64 %data) !dbg !4 {
entry:
  %a = sub i64 %data, 8
  %p = inttoptr i64 %a to ptr
  %v = load i8, ptr %p, align 1
  ret i8 %v
}`,
			want:         []string{"  %ptr.a = getelementptr i8, ptr %ptr.data, i64 -8\n"},
			wantModified: true,
		},
		{
			name: "comparisons of integers, and of an address with a constant",
			fn: `define i1 @f(i64 %data, i64 %i, i64 %n) !dbg !4 {
entry:
  %small = icmp ult i64 %i, %n
  %p = inttoptr i64 %data to ptr
  %high = icmp ugt i64 %data, 4096
  %both = and i1 %small, %high
  ret i1 %both
}`,
			want:         []string{"  %small = icmp ult i64 %i, %n\n", "  %high = icmp ugt i64 %data, 4096\n"},
			wantModified: true,
		},
		{
			name: "no addresses",
			fn: `define i64 @f(i64 %a, i64 %b) !dbg !4 {
entry:
  %s = add i64 %a, %b
  %c = icmp ult i64 %s, %b
  %r = select i1 %c, i64 %a, i64 %s
  ret i64 %r
}`,
			want:    []string{"  %s = add i64 %a, %b\n", "  %c = icmp ult i64 %s, %b\n"},
			notWant: []string{"ptr."},
		},
	}
	opt, optErr := exec.LookPath("opt")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.fn + "\n" + addressArithmeticMeta)
			if err != nil {
				t.Fatal(err)
			}
			if err := addressArithmeticModule(m); err != nil {
				t.Fatal(err)
			}
			if got := m.Functions[0].Modified; got != tt.wantModified {
				t.Errorf("Modified = %v, want %v", got, tt.wantModified)
			}
			out := ir.Serialize(m)
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("output does not contain %q:\n%s", w, out)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(out, w) {
					t.Errorf("output contains %q:\n%s", w, out)
				}
			}
			if optErr != nil {
				return
			}
			ll := filepath.Join(t.TempDir(), "f.ll")
			if err := os.WriteFile(ll, []byte(out), 0o600); err != nil {
				t.Fatal(err)
			}
			if msg, err := exec.Command(opt, "-passes=verify", "-disable-output", ll).CombinedOutput(); err != nil {
				t.Errorf("opt rejects the output: %v\n%s\n%s", err, msg, out)
			}
		})
	}
}

func TestParseAddrInst(t *testing.T) {
	tests := []struct {
		line   string
		want   addrInst
		wantOK bool
	}{
		{"  %0 = add i64 %data, %i, !dbg !5", addrInst{name: "%0", op: "add", x: "%data", y: "%i"}, true},
		{"  %1 = add nuw nsw i64 %0, 1", addrInst{name: "%1", op: "add", x: "%0", y: "1"}, true},
		{`  %s = add i64 %"x y", -2`, addrInst{name: "%s", op: "add", x: `%"x y"`, y: "-2"}, true},
		{"  %a = sub i64 %data, 8", addrInst{name: "%a", op: "sub", x: "%data", y: "8"}, true},
		{"  %c = icmp ugt i64 %1, %end", addrInst{name: "%c", op: "icmp", pred: "ugt", x: "%1", y: "%end"}, true},
		{"  %p = inttoptr i64 %3 to ptr, !dbg !7", addrInst{name: "%p", op: "inttoptr", x: "%3"}, true},
		{"  %b = ptrtoint ptr %s to i64", addrInst{name: "%b", op: "ptrtoint", x: "%s"}, true},
		{"  %g = ptrtoint ptr @events to i64", addrInst{name: "%g", op: "ptrtoint", x: "@events"}, true},
		{
			"  %p = phi i64 [ %data, %entry ], [ 0, %loop ]",
			addrInst{name: "%p", op: "phi", incoming: []string{"%data", "0"}}, true,
		},
		{"  %c = icmp eq i64 %a, %b", addrInst{}, false},
		{"  %c = icmp slt i64 %a, %b", addrInst{}, false},
		{"  %s = add i32 %a, %b", addrInst{}, false},
		{"  %s = add i64 ptrtoint (ptr @g to i64), 8", addrInst{}, false},
		{"  %p = inttoptr i64 4096 to ptr", addrInst{}, false},
		{"  %p = inttoptr i32 %a to ptr", addrInst{}, false},
		{"  %q = phi ptr [ %a, %entry ]", addrInst{}, false},
		{"  %r = call i64 @f(i64 %a)", addrInst{}, false},
		{"  store i64 %a, ptr %p, align 8", addrInst{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			m, err := ir.Parse("define void @f() {\nentry:\n" + tt.line + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			ir.EnsureBlocks(m.Functions[0])
			got, ok := parseAddrInst(m.Functions[0].Blocks[0].Instructions[0])
			if ok != tt.wantOK || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseAddrInst(%q) = %+v, %v, want %+v, %v", tt.line, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestInstBody(t *testing.T) {
	tests := []struct {
		line, want string
		wantOK     bool
	}{
		{"  %0 = add i64 %a, 1, !dbg !5", "add i64 %a, 1", true},
		{"  %p = phi i64 [ %a, %entry ], [ %b, %loop ]", "phi i64 [ %a, %entry ], [ %b, %loop ]", true},
		{"  store i64 %a, ptr %p, align 8, !dbg !5", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			m, err := ir.Parse("define void @f() {\nentry:\n" + tt.line + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			ir.EnsureBlocks(m.Functions[0])
			got, ok := instBody(m.Functions[0].Blocks[0].Instructions[0])
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("instBody(%q) = %q, %v, want %q, %v", tt.line, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestTwoOperands(t *testing.T) {
	tests := []struct {
		s, wantX, wantY string
		wantOK          bool
	}{
		{"i64 %a, %b", "%a", "%b", true},
		{"i64 %a, 8", "%a", "8", true},
		{"i32 %a, %b", "", "", false},
		{"i64 %a", "", "", false},
		{"i64 %a, %b, %c", "", "", false},
		{"i64 %a, ptrtoint (ptr @g to i64)", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			x, y, ok := twoOperands(tt.s, "i64 ")
			if x != tt.wantX || y != tt.wantY || ok != tt.wantOK {
				t.Errorf("twoOperands(%q) = %q, %q, %v, want %q, %q, %v", tt.s, x, y, ok, tt.wantX, tt.wantY, tt.wantOK)
			}
		})
	}
}

func TestCastOperand(t *testing.T) {
	tests := []struct {
		s, typ, suffix, want string
		wantOK               bool
	}{
		{"i64 %a to ptr", "i64 ", " to ptr", "%a", true},
		{"ptr @g to i64", "ptr ", " to i64", "@g", true},
		{"i32 %a to ptr", "i64 ", " to ptr", "", false},
		{"i64 %a to ptr addrspace(1)", "i64 ", " to ptr", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			got, ok := castOperand(tt.s, tt.typ, tt.suffix)
			if ok != tt.wantOK || ok && got != tt.want {
				t.Errorf("castOperand(%q) = %q, %v, want %q, %v", tt.s, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestPhiIncoming(t *testing.T) {
	tests := []struct {
		s      string
		want   []string
		wantOK bool
	}{
		{"i64 [ %a, %entry ], [ 0, %loop ]", []string{"%a", "0"}, true},
		{"i64 [ %a, %entry ]", []string{"%a"}, true},
		{"ptr [ %a, %entry ]", nil, false},
		{"i64 ", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			got, ok := phiIncoming(tt.s)
			if !reflect.DeepEqual(got, tt.want) || ok != tt.wantOK {
				t.Errorf("phiIncoming(%q) = %q, %v, want %q, %v", tt.s, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestIsValue(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{"%5", true},
		{"%data", true},
		{`%"a b"`, true},
		{"%", false},
		{"8", false},
		{"@g", false},
		{"%a, %b", false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := isValue(tt.s); got != tt.want {
				t.Errorf("isValue(%q) = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}

func TestIsOperand(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{"%a", true},
		{"8", true},
		{"-8", true},
		{"@g", false},
		{"undef", false},
		{"ptrtoint (ptr @g to i64)", false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := isOperand(tt.s); got != tt.want {
				t.Errorf("isOperand(%q) = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}

func TestAddressValues(t *testing.T) {
	add := func(name, x, y string) addrInst { return addrInst{name: name, op: "add", x: x, y: y} }
	toPtr := func(name, x string) addrInst { return addrInst{name: name, op: "inttoptr", x: x} }
	tests := []struct {
		name  string
		insts []addrInst
		want  []string
	}{
		{"nothing converted to a pointer", []addrInst{add("%s", "%a", "%b")}, nil},
		{"value converted to a pointer", []addrInst{toPtr("%p", "%a")}, []string{"%a"}},
		{
			"base of an add of two values is the first",
			[]addrInst{add("%v", "%a", "%b"), toPtr("%p", "%v")},
			[]string{"%a", "%v"},
		},
		{
			"base of an add is the address operand",
			[]addrInst{add("%v", "%i", "%a"), toPtr("%q", "%a"), toPtr("%p", "%v")},
			[]string{"%a", "%v"},
		},
		{
			"compared with an address",
			[]addrInst{add("%v", "%a", "1"), {name: "%c", op: "icmp", pred: "ugt", x: "%v", y: "%end"}, toPtr("%p", "%a")},
			[]string{"%a", "%end", "%v"},
		},
		{
			"compared with a constant",
			[]addrInst{toPtr("%p", "%a"), {name: "%c", op: "icmp", pred: "ugt", x: "%a", y: "4096"}},
			[]string{"%a"},
		},
		{
			"phi of an address and the adds it is the base of",
			[]addrInst{
				{name: "%p", op: "phi", incoming: []string{"%data", "%next"}},
				toPtr("%q", "%p"),
				add("%next", "%p", "%len"),
			},
			[]string{"%data", "%next", "%p"},
		},
		{
			"constant subtracted from an address",
			[]addrInst{{name: "%v", op: "sub", x: "%a", y: "8"}, toPtr("%p", "%v")},
			[]string{"%a", "%v"},
		},
		{
			"difference of addresses",
			[]addrInst{{name: "%len", op: "sub", x: "%end", y: "%a"}, toPtr("%p", "%a"), toPtr("%q", "%end")},
			[]string{"%a", "%end"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := slices.Sorted(maps.Keys(addressValues(tt.insts)))
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("addressValues() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSpread(t *testing.T) {
	tests := []struct {
		name  string
		d     addrInst
		addrs []string
		want  []string
	}{
		{"add computing an address", addrInst{name: "%v", op: "add", x: "%a", y: "%i"}, []string{"%v"}, []string{"%a", "%v"}},
		{"add of an address", addrInst{name: "%v", op: "add", x: "%i", y: "%a"}, []string{"%a"}, []string{"%a", "%v"}},
		{"add of no address", addrInst{name: "%v", op: "add", x: "%a", y: "%i"}, nil, nil},
		{"sub of a constant", addrInst{name: "%v", op: "sub", x: "%a", y: "8"}, []string{"%a"}, []string{"%a", "%v"}},
		{"sub of a value", addrInst{name: "%v", op: "sub", x: "%a", y: "%b"}, []string{"%a", "%b"}, nil},
		{
			"comparison with an address",
			addrInst{name: "%c", op: "icmp", pred: "ult", x: "%a", y: "%end"}, []string{"%a"}, []string{"%a", "%end"},
		},
		{"comparison of no address", addrInst{name: "%c", op: "icmp", pred: "ult", x: "%i", y: "%n"}, nil, nil},
		{
			"phi of an address",
			addrInst{name: "%p", op: "phi", incoming: []string{"%a", "%b"}}, []string{"%b"}, []string{"%p", "%a", "%b"},
		},
		{"phi that is an address", addrInst{name: "%p", op: "phi", incoming: []string{"%a"}}, []string{"%p"}, []string{"%p", "%a"}},
		{"phi of no address", addrInst{name: "%p", op: "phi", incoming: []string{"%a"}}, nil, nil},
		{"conversion", addrInst{name: "%q", op: "inttoptr", x: "%a"}, []string{"%a"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addrs := map[string]bool{}
			for _, a := range tt.addrs {
				addrs[a] = true
			}
			if got := tt.d.spread(addrs); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("spread() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBase(t *testing.T) {
	tests := []struct {
		name               string
		d                  addrInst
		addrs              []string
		wantBase, wantOffs string
		wantOK             bool
	}{
		{"first of two values", addrInst{op: "add", x: "%a", y: "%b"}, nil, "%a", "%b", true},
		{"the address of two values", addrInst{op: "add", x: "%i", y: "%a"}, []string{"%a"}, "%a", "%i", true},
		{"first of two addresses", addrInst{op: "add", x: "%a", y: "%b"}, []string{"%a", "%b"}, "%a", "%b", true},
		{"value plus a constant", addrInst{op: "add", x: "8", y: "%a"}, nil, "%a", "8", true},
		{"constant subtracted", addrInst{op: "sub", x: "%a", y: "8"}, nil, "%a", "-8", true},
		{"negative constant subtracted", addrInst{op: "sub", x: "%a", y: "-8"}, nil, "%a", "8", true},
		{"value subtracted", addrInst{op: "sub", x: "%a", y: "%b"}, nil, "", "", false},
		{"two constants", addrInst{op: "add", x: "1", y: "2"}, nil, "", "", false},
		{"no add", addrInst{op: "icmp", x: "%a", y: "%b"}, nil, "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addrs := map[string]bool{}
			for _, a := range tt.addrs {
				addrs[a] = true
			}
			base, offset, ok := tt.d.base(addrs)
			if base != tt.wantBase || offset != tt.wantOffs || ok != tt.wantOK {
				t.Errorf("base() = %q, %q, %v, want %q, %q, %v", base, offset, ok, tt.wantBase, tt.wantOffs, tt.wantOK)
			}
		})
	}
}

func TestLocalNames(t *testing.T) {
	m, err := ir.Parse("define void @f(i64 %a, ptr noundef %b) {\nentry:\n  %0 = add i64 %a, 1\n  br label %next\n\nnext:\n  ret void\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	fn := m.Functions[0]
	ir.EnsureBlocks(fn)
	tests := []struct {
		name string
		want bool
	}{
		{"%a", true},
		{"%b", true},
		{"%0", true},
		{"%entry", true},
		{"%next", true},
		{"%1", false},
	}
	names := localNames(fn)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := names[tt.name]; got != tt.want {
				t.Errorf("localNames()[%q] = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestPointerName(t *testing.T) {
	tests := []struct {
		v     string
		taken []string
		want  string
	}{
		{"%5", nil, "%ptr.5"},
		{"%data", nil, "%ptr.data"},
		{`%"a b"`, nil, `%"ptr.a b"`},
		{"%data", []string{"%ptr.data"}, "%ptr.data.1"},
		{"%data", []string{"%ptr.data", "%ptr.data.1"}, "%ptr.data.2"},
	}
	for _, tt := range tests {
		t.Run(tt.v, func(t *testing.T) {
			taken := map[string]bool{}
			for _, n := range tt.taken {
				taken[n] = true
			}
			if got := pointerName(tt.v, taken); got != tt.want || !taken[got] {
				t.Errorf("pointerName(%q) = %q (taken %v), want %q taken", tt.v, got, taken[got], tt.want)
			}
		})
	}
}
