package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestModuleRewriteModule(t *testing.T) {
	tests := []struct {
		name       string
		triple     string
		dataLayout string
		attrBody   string
		wantTriple string
		wantStrip  string
	}{
		{
			name:       "retargets and strips target-cpu",
			triple:     "x86_64-unknown-linux-gnu",
			dataLayout: "e-m:o",
			attrBody:   `"target-cpu"="generic" nounwind`,
			wantTriple: "bpf",
			wantStrip:  "target-cpu",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ag := &ir.AttrGroup{
				ID:   "0",
				Body: tt.attrBody,
			}
			m := &ir.Module{
				Triple:     tt.triple,
				DataLayout: tt.dataLayout,
				AttrGroups: []*ir.AttrGroup{ag},
			}
			if err := moduleRewriteModule(m); err != nil {
				t.Fatal(err)
			}
			if m.Triple != tt.wantTriple {
				t.Errorf("triple = %q, want %q", m.Triple, tt.wantTriple)
			}
			if strings.Contains(ag.Body, tt.wantStrip) {
				t.Errorf("%s not stripped", tt.wantStrip)
			}
		})
	}
}

func TestRetargetModule(t *testing.T) {
	tests := []struct {
		name       string
		triple     string
		dataLayout string
		wantTriple string
		wantErr    string
	}{
		{
			name:       "x86 to bpf",
			triple:     "x86_64-unknown-linux-gnu",
			dataLayout: "e-m:o",
			wantTriple: "bpf",
		},
		{
			name:       "already bpf",
			triple:     "bpf",
			dataLayout: "",
			wantTriple: "bpf",
		},
		{
			name:       "32-bit arm",
			triple:     "armv7-unknown-linux-gnueabihf",
			dataLayout: "e-m:e-p:32:32-Fi8-i64:64-v128:64:128-a:0:32-n32-S64",
			wantTriple: "armv7-unknown-linux-gnueabihf",
			wantErr:    "32-bit pointers",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Triple: tt.triple, DataLayout: tt.dataLayout}
			err := retargetModule(m)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("retargetModule() = %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("retargetModule() = %v, want an error containing %q", err, tt.wantErr)
			}
			if m.Triple != tt.wantTriple {
				t.Errorf("triple = %q, want %q", m.Triple, tt.wantTriple)
			}
		})
	}
}

func TestRecordArch(t *testing.T) {
	comment := func(arch string) string {
		return `module asm ".section .comment,\22MS\22,@progbits,1"` + "\n" + `module asm ".asciz \22tinybpf arch=` + arch + `\22"`
	}
	tests := []struct {
		name   string
		input  string
		triple string // the module's triple, when no line of input sets it
		want   string
	}{
		{
			name:  "amd64, after the triple",
			input: "target triple = \"x86_64-unknown-linux\"\ndefine void @f() {\n  ret void\n}",
			want:  "target triple = \"x86_64-unknown-linux\"\n" + comment("amd64") + "\ndefine void @f() {\n  ret void\n}",
		},
		{
			name:  "arm64, as TinyGo names it for Linux",
			input: "target triple = \"aarch64-unknown-linux-musleabihf\"",
			want:  "target triple = \"aarch64-unknown-linux-musleabihf\"\n" + comment("arm64"),
		},
		{
			name:  "arm64, as Apple names it",
			input: "target triple = \"arm64-apple-macosx11.0.0\"",
			want:  "target triple = \"arm64-apple-macosx11.0.0\"\n" + comment("arm64"),
		},
		{
			name:  "no architecture for BPF's triple",
			input: "target triple = \"bpf\"",
			want:  "target triple = \"bpf\"",
		},
		{
			name:  "no architecture for one tinybpf does not build for",
			input: "target triple = \"riscv64-unknown-linux\"",
			want:  "target triple = \"riscv64-unknown-linux\"",
		},
		{
			name:   "first, without a triple line",
			input:  "; a module built by hand",
			triple: "x86_64-unknown-linux",
			want:   comment("amd64") + "\n; a module built by hand",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.input)
			if err != nil {
				t.Fatal(err)
			}
			if tt.triple != "" {
				m.Triple = tt.triple
			}
			recordArch(m)
			if got := ir.Serialize(m); got != tt.want {
				t.Errorf("recordArch gives\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestCheckDataLayout(t *testing.T) {
	tests := []struct {
		name    string
		layout  string
		wantErr string
	}{
		{name: "none", layout: ""},
		{name: "linux/amd64", layout: "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"},
		{name: "linux/arm64", layout: "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"},
		{name: "darwin/arm64", layout: "e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-n32:64-S128-Fn32"},
		{name: "bpf", layout: "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"},
		{name: "32-bit arm", layout: "e-m:e-p:32:32-Fi8-i64:64-v128:64:128-a:0:32-n32-S64", wantErr: "32-bit pointers"},
		{name: "32-bit pointers in address space 0", layout: "e-p0:32:32-n32", wantErr: "32-bit pointers"},
		{name: "big-endian", layout: "E-m:e-i64:64-n32:64-S128", wantErr: "big-endian"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkDataLayout(tt.layout)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("checkDataLayout() = %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("checkDataLayout() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestStripAttributesModule(t *testing.T) {
	tests := []struct {
		name         string
		attrBody     string
		wantAbsent   []string
		wantPresent  []string
		wantModified bool
	}{
		{
			name:         "strips target-cpu and target-features",
			attrBody:     ` "target-cpu"="generic" "target-features"="+neon" nounwind `,
			wantAbsent:   []string{"target-cpu", "target-features"},
			wantPresent:  []string{"nounwind"},
			wantModified: true,
		},
		{
			name:         "no target attrs leaves body unchanged",
			attrBody:     ` nounwind `,
			wantAbsent:   []string{"target-cpu", "target-features"},
			wantModified: false,
		},
		{
			name:         "strips uwtable",
			attrBody:     ` nounwind uwtable(sync) "target-cpu"="x86-64" `,
			wantAbsent:   []string{"uwtable", "target-cpu"},
			wantPresent:  []string{"nounwind"},
			wantModified: true,
		},
		{
			name:         "strips alloc attributes",
			attrBody:     ` allockind("alloc,zeroed") allocsize(0) "alloc-family"="runtime.alloc" "target-cpu"="generic" "target-features"="+ete,+fp-armv8,+neon,+trbe,+v8a" `,
			wantAbsent:   []string{"allockind", "allocsize", "alloc-family", "target-cpu", "target-features"},
			wantPresent:  []string{"nounwind"},
			wantModified: true,
		},
		{
			name:         "empty after stripping substitutes nounwind",
			attrBody:     ` "target-cpu"="generic" "target-features"="+neon" `,
			wantAbsent:   []string{"target-cpu", "target-features"},
			wantPresent:  []string{"nounwind"},
			wantModified: true,
		},
		{
			name:         "preserves memory and other attrs",
			attrBody:     ` nounwind memory(readwrite, inaccessiblemem: write) "target-cpu"="generic" "target-features"="+neon" `,
			wantAbsent:   []string{"target-cpu", "target-features"},
			wantPresent:  []string{"nounwind", "memory(readwrite, inaccessiblemem: write)"},
			wantModified: true,
		},
		{
			name:         "preserves cold noreturn attrs",
			attrBody:     ` cold noreturn nounwind memory(inaccessiblemem: write) `,
			wantPresent:  []string{"cold", "noreturn", "nounwind", "memory(inaccessiblemem: write)"},
			wantModified: false,
		},
		{
			name:         "empty body",
			attrBody:     "",
			wantModified: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ag := &ir.AttrGroup{
				ID:   "0",
				Body: tt.attrBody,
			}
			m := &ir.Module{AttrGroups: []*ir.AttrGroup{ag}}
			stripAttributesModule(m)
			for _, absent := range tt.wantAbsent {
				if strings.Contains(ag.Body, absent) {
					t.Errorf("%s not stripped from %q", absent, ag.Body)
				}
			}
			for _, present := range tt.wantPresent {
				if !strings.Contains(ag.Body, present) {
					t.Errorf("%s missing from %q", present, ag.Body)
				}
			}
			if ag.Modified != tt.wantModified {
				t.Errorf("Modified = %v, want %v", ag.Modified, tt.wantModified)
			}
		})
	}
}

func TestTokenizeAttrs(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "mixed attrs from tinygo",
			body: ` allockind("alloc,zeroed") allocsize(0) "alloc-family"="runtime.alloc" "target-cpu"="generic" "target-features"="+ete,+fp-armv8" `,
			want: []string{`allockind("alloc,zeroed")`, `allocsize(0)`, `"alloc-family"="runtime.alloc"`, `"target-cpu"="generic"`, `"target-features"="+ete,+fp-armv8"`},
		},
		{
			name: "bare words",
			body: `nounwind cold noreturn`,
			want: []string{"nounwind", "cold", "noreturn"},
		},
		{
			name: "memory with nested parens",
			body: `nounwind memory(readwrite, inaccessiblemem: write)`,
			want: []string{"nounwind", "memory(readwrite, inaccessiblemem: write)"},
		},
		{
			name: "empty",
			body: "",
			want: nil,
		},
		{
			name: "only spaces",
			body: "   ",
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tokenizeAttrs(tt.body)
			if len(got) != len(tt.want) {
				t.Fatalf("tokenizeAttrs() = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("token[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}
