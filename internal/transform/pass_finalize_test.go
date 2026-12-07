package transform

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestFinalizeModule(t *testing.T) {
	tests := []struct {
		name           string
		funcName       string
		orphanDeclName string
		wantLicense    bool
		wantOrphanGone bool
	}{
		{
			name:           "adds license and removes orphan declares",
			funcName:       "my_func",
			orphanDeclName: "unused_func",
			wantLicense:    true,
			wantOrphanGone: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: tt.funcName, Raw: "define i32 @" + tt.funcName + "() {"}
			orphanDecl := &ir.Declare{Name: tt.orphanDeclName, Raw: "declare void @" + tt.orphanDeclName + "()"}
			m := &ir.Module{
				Functions: []*ir.Function{fn},
				Declares:  []*ir.Declare{orphanDecl},
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopDeclare, Declare: orphanDecl, Raw: orphanDecl.Raw},
					{Kind: ir.TopBlank, Raw: ""},
					{Kind: ir.TopFunction, Function: fn, Raw: fn.Raw},
					{Kind: ir.TopBlank, Raw: ""},
				},
			}
			finalizeModule(m, nil)
			hasLicense := false
			for _, g := range m.Globals {
				if g.Section == "license" {
					hasLicense = true
				}
			}
			if hasLicense != tt.wantLicense {
				t.Errorf("license present = %v, want %v", hasLicense, tt.wantLicense)
			}
			if tt.wantOrphanGone {
				for _, e := range m.Entries {
					if e.Kind == ir.TopDeclare && !e.Removed && e.Declare != nil && e.Declare.Name == tt.orphanDeclName {
						t.Error("unreferenced declare should be cleaned up")
					}
				}
			}
		})
	}
}

func TestStripKfuncPrefixModule(t *testing.T) {
	tests := []struct {
		name       string
		ir         string
		want       []string
		wantAbsent []string
	}{
		{
			name: "renames a kfunc and strips the context argument",
			ir: "declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr) #0\n\n" +
				"define i32 @prog(ptr %ctx) {\nentry:\n" +
				"  %0 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 42, ptr undef), !dbg !5\n  ret i32 0\n}\n",
			want:       []string{"declare ptr @bpf_task_from_pid(i32)", "call ptr @bpf_task_from_pid(i32 42), !dbg !5"},
			wantAbsent: []string{"main.bpfKfunc", "undef"},
		},
		{
			name: "kfunc of five parameters",
			ir: "declare void @main.bpfKfuncScxBpfDsqInsertVtime(ptr, i64, i64, i64, i64, ptr)\n\n" +
				"define i32 @prog(ptr %p) {\nentry:\n" +
				"  call void @main.bpfKfuncScxBpfDsqInsertVtime(ptr %p, i64 1, i64 2, i64 3, i64 4, ptr undef)\n" +
				"  ret i32 0\n}\n",
			want: []string{
				"declare void @scx_bpf_dsq_insert_vtime(ptr, i64, i64, i64, i64)",
				"call void @scx_bpf_dsq_insert_vtime(ptr %p, i64 1, i64 2, i64 3, i64 4)",
			},
			wantAbsent: []string{"undef"},
		},
		{
			name: "kfunc called twice",
			ir: "declare void @main.bpfKfuncBpfTaskRelease(ptr, ptr)\n\n" +
				"define i32 @prog(ptr %t) {\nentry:\n  call void @main.bpfKfuncBpfTaskRelease(ptr %t, ptr undef)\n" +
				"  call void @main.bpfKfuncBpfTaskRelease(ptr %t, ptr undef)\n  ret i32 0\n}\n",
			want:       []string{"declare void @bpf_task_release(ptr)", "call void @bpf_task_release(ptr %t)\n  call void @bpf_task_release(ptr %t)"},
			wantAbsent: []string{"undef"},
		},
		{
			name: "no kfuncs",
			ir: "declare ptr @main.bpfMapLookupElem(ptr, ptr)\n\n" +
				"define i32 @prog(ptr %p) {\nentry:\n  %0 = call ptr @main.bpfMapLookupElem(ptr %p, ptr undef)\n" +
				"  ret i32 0\n}\n",
			want: []string{"declare ptr @main.bpfMapLookupElem(ptr, ptr)", "call ptr @main.bpfMapLookupElem(ptr %p, ptr undef)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + "\n!5 = !{}\n")
			if err != nil {
				t.Fatal(err)
			}
			stripKfuncPrefixModule(m)
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			for _, absent := range tt.wantAbsent {
				if strings.Contains(out, absent) {
					t.Errorf("output has %q:\n%s", absent, out)
				}
			}
		})
	}
}

func TestStripContextParam(t *testing.T) {
	tests := []struct {
		params string
		want   string
	}{
		{"i32, ptr", "i32"},
		{"ptr", ""},
		{"ptr, i64, i64, i64, i64, ptr", "ptr, i64, i64, i64, i64"},
		{"i32, ptr %context", "i32"},
		{"i32, i64", "i32, i64"},
		{"i32, ptrx", "i32, ptrx"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.params, func(t *testing.T) {
			if got := stripContextParam(tt.params); got != tt.want {
				t.Errorf("stripContextParam(%q) = %q, want %q", tt.params, got, tt.want)
			}
		})
	}
}

func TestAddLicenseModule(t *testing.T) {
	tests := []struct {
		name        string
		globals     []*ir.Global
		entries     []ir.TopLevelEntry
		functions   []*ir.Function
		wantAdded   bool
		wantGlobals int
	}{
		{
			name: "adds license when missing with func entry",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Raw: "@g = global i32 0"},
				{Kind: ir.TopBlank, Raw: ""},
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "my_func", Raw: "define i32 @my_func() {"}},
				{Kind: ir.TopBlank, Raw: ""},
			},
			functions:   []*ir.Function{{Name: "my_func", Raw: "define i32 @my_func() {"}},
			wantAdded:   true,
			wantGlobals: 1,
		},
		{
			// The slice has no room beyond the function, which used to be sliced past.
			name: "adds license before a function that is the last entry",
			entries: slices.Clip([]ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Raw: "@g = global i32 0"},
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "my_func", Raw: "define i32 @my_func() {"}},
			}),
			functions:   []*ir.Function{{Name: "my_func", Raw: "define i32 @my_func() {"}},
			wantAdded:   true,
			wantGlobals: 1,
		},
		{
			name:        "adds license when no func entry (appends)",
			entries:     []ir.TopLevelEntry{{Kind: ir.TopGlobal, Raw: "@g = global i32 0"}},
			wantAdded:   true,
			wantGlobals: 1,
		},
		{
			name:        "skips when license global exists",
			globals:     []*ir.Global{{Name: "_license", Section: "license"}},
			wantGlobals: 1,
		},
		{
			name: "skips when license in entry Raw",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Global: &ir.Global{Name: "_license"}, Raw: `@_license = global [4 x i8] c"GPL\00", section "license"`},
			},
			wantGlobals: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{
				Globals:   tt.globals,
				Entries:   tt.entries,
				Functions: tt.functions,
			}
			before := len(m.Globals)
			addLicenseModule(m)
			if tt.wantAdded {
				found := false
				for _, g := range m.Globals {
					if g.Section == "license" {
						found = true
					}
				}
				if !found {
					t.Error("expected license global to be added")
				}
			} else if tt.wantGlobals > 0 {
				if len(m.Globals) != before {
					t.Error("should not add duplicate license")
				}
			}
		})
	}
}

func TestRemoveUnreferencedDeclares(t *testing.T) {
	tests := []struct {
		name        string
		entries     []ir.TopLevelEntry
		wantRemoved []bool
	}{
		{
			name: "keeps referenced and removes unreferenced declares",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopDeclare, Declare: &ir.Declare{Name: "used", Raw: "declare void @used()"}, Raw: "declare void @used()"},
				{Kind: ir.TopDeclare, Declare: &ir.Declare{Name: "unused", Raw: "declare void @unused()"}, Raw: "declare void @unused()"},
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "f", Raw: "define i32 @f() { call void @used() }"}, Raw: "define i32 @f() { call void @used() }"},
			},
			wantRemoved: []bool{false, true, false},
		},
		{
			name: "declare with Removed flag propagates to entry",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopDeclare, Declare: &ir.Declare{Name: "already_removed", Removed: true, Raw: "declare void @already_removed()"}, Raw: "declare void @already_removed()"},
			},
			wantRemoved: []bool{true},
		},
		{
			name: "removes attr comment preceding unreferenced declare",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopComment, Raw: "; Function Attrs: nounwind"},
				{Kind: ir.TopDeclare, Declare: &ir.Declare{Name: "unused", Raw: "declare void @unused()"}, Raw: "declare void @unused()"},
			},
			wantRemoved: []bool{true, true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: tt.entries}
			refs := buildModuleIdentRefs(m)
			removeUnreferencedDeclares(m, refs)
			for i, want := range tt.wantRemoved {
				if m.Entries[i].Removed != want {
					t.Errorf("entry %d Removed = %v, want %v", i, m.Entries[i].Removed, want)
				}
			}
		})
	}
}

func TestRemoveUnreferencedGlobals(t *testing.T) {
	tests := []struct {
		name        string
		wantRemoved []bool
	}{
		{
			name:        "keeps used and section globals, removes unused",
			wantRemoved: []bool{false, true, false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: "f", Raw: "define i32 @f() {", BodyRaw: []string{"  load i32, ptr @used_g"}}
			usedG := &ir.Global{Name: "used_g", Raw: "@used_g = global i32 0"}
			unusedG := &ir.Global{Name: "unused_g", Raw: "@unused_g = global i32 0"}
			sectionG := &ir.Global{Name: "sec_g", Section: "license", Raw: `@sec_g = global [4 x i8] c"GPL\00", section "license"`}
			m := &ir.Module{
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopGlobal, Global: usedG, Raw: usedG.Raw},
					{Kind: ir.TopGlobal, Global: unusedG, Raw: unusedG.Raw},
					{Kind: ir.TopGlobal, Global: sectionG, Raw: sectionG.Raw},
					{Kind: ir.TopFunction, Function: fn, Raw: fn.Raw},
				},
			}
			refs := buildModuleIdentRefs(m)
			removeUnreferencedGlobals(m, refs)
			for i, want := range tt.wantRemoved {
				if m.Entries[i].Removed != want {
					t.Errorf("entry %d Removed = %v, want %v", i, m.Entries[i].Removed, want)
				}
			}
		})
	}
}

func TestRemoveUnusedAttrGroups(t *testing.T) {
	tests := []struct {
		name        string
		funcRaw     string
		attrGroups  []struct{ id, body string }
		wantRemoved []bool
	}{
		{
			name:        "keeps referenced attr group, removes unused",
			funcRaw:     "define i32 @f() #0 {",
			attrGroups:  []struct{ id, body string }{{"0", "nounwind"}, {"1", "readonly"}},
			wantRemoved: []bool{false, true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries := []ir.TopLevelEntry{
				{Kind: ir.TopFunction, Function: &ir.Function{Raw: tt.funcRaw}},
			}
			for _, ag := range tt.attrGroups {
				entries = append(entries, ir.TopLevelEntry{
					Kind:      ir.TopAttrGroup,
					AttrGroup: &ir.AttrGroup{ID: ag.id, Body: ag.body},
				})
			}
			m := &ir.Module{Entries: entries}
			removeUnusedAttrGroups(m)
			for i, want := range tt.wantRemoved {
				// attr group entries start at index 1
				if m.Entries[i+1].Removed != want {
					t.Errorf("attr #%s Removed = %v, want %v", tt.attrGroups[i].id, m.Entries[i+1].Removed, want)
				}
			}
		})
	}
}

func TestBuildModuleIdentRefs(t *testing.T) {
	tests := []struct {
		name     string
		entries  []ir.TopLevelEntry
		wantRefs map[string]int
	}{
		{
			name: "tracks global and function references",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Raw: `@my_global = global i32 42`},
				{Kind: ir.TopFunction, Function: &ir.Function{
					Raw:     `define i32 @my_func(ptr %ctx) {`,
					BodyRaw: []string{"  %0 = load i32, ptr @my_global"},
				}},
			},
			wantRefs: map[string]int{"@my_global": 2, "@my_func": 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: tt.entries}
			refs := buildModuleIdentRefs(m)
			for ident, wantCount := range tt.wantRefs {
				if len(refs[ident]) != wantCount {
					t.Errorf("%s referenced in %d entries, want %d", ident, len(refs[ident]), wantCount)
				}
			}
		})
	}
}

func TestIdentReferencedElsewhere(t *testing.T) {
	tests := []struct {
		name   string
		refs   map[string][]int
		ident  string
		defIdx int
		want   bool
	}{
		{"referenced elsewhere", map[string][]int{"@foo": {0, 3}}, "@foo", 0, true},
		{"only self-reference", map[string][]int{"@foo": {2}}, "@foo", 2, false},
		{"no references", map[string][]int{}, "@foo", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := identReferencedElsewhere(tt.refs, tt.ident, tt.defIdx); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsAttrComment(t *testing.T) {
	tests := []struct {
		name  string
		entry ir.TopLevelEntry
		want  bool
	}{
		{"attrs comment", ir.TopLevelEntry{Kind: ir.TopComment, Raw: "; Function Attrs: nounwind"}, true},
		{"other comment", ir.TopLevelEntry{Kind: ir.TopComment, Raw: "; some comment"}, false},
		{"removed", ir.TopLevelEntry{Kind: ir.TopComment, Raw: "; Function Attrs:", Removed: true}, false},
		{"wrong kind", ir.TopLevelEntry{Kind: ir.TopBlank, Raw: "; Function Attrs:"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isAttrComment(tt.entry); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCollectUsedAttrIDsFromModule(t *testing.T) {
	tests := []struct {
		name       string
		funcRaw    string
		attrIDs    []string
		wantUsed   []string
		wantUnused []string
	}{
		{
			name:       "identifies used and unused attr IDs",
			funcRaw:    `define i32 @f(ptr %ctx) #0 {`,
			attrIDs:    []string{"0", "1"},
			wantUsed:   []string{"0"},
			wantUnused: []string{"1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries := []ir.TopLevelEntry{
				{Kind: ir.TopFunction, Function: &ir.Function{
					Raw:     tt.funcRaw,
					BodyRaw: []string{"  ret i32 0"},
				}},
			}
			for _, id := range tt.attrIDs {
				entries = append(entries, ir.TopLevelEntry{
					Kind:      ir.TopAttrGroup,
					AttrGroup: &ir.AttrGroup{ID: id, Body: "nounwind"},
				})
			}
			m := &ir.Module{Entries: entries}
			used := collectUsedAttrIDsFromModule(m)
			for _, id := range tt.wantUsed {
				if !used[id] {
					t.Errorf("attr #%s should be used", id)
				}
			}
			for _, id := range tt.wantUnused {
				if used[id] {
					t.Errorf("attr #%s should not be used", id)
				}
			}
		})
	}
}

func TestMarkOrphanedAttrCommentsInModule(t *testing.T) {
	tests := []struct {
		name        string
		entries     []ir.TopLevelEntry
		wantRemoved []bool
	}{
		{
			name: "keeps comment before function, removes orphaned comment",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopComment, Raw: "; Function Attrs: nounwind"},
				{Kind: ir.TopFunction, Function: &ir.Function{Raw: "define i32 @f() {"}},
				{Kind: ir.TopComment, Raw: "; Function Attrs: readonly"},
				{Kind: ir.TopMetadata, Raw: "!0 = !{}"},
			},
			wantRemoved: []bool{false, false, true, false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: tt.entries}
			markOrphanedAttrCommentsInModule(m)
			for i, want := range tt.wantRemoved {
				if m.Entries[i].Removed != want {
					t.Errorf("entry %d Removed = %v, want %v", i, m.Entries[i].Removed, want)
				}
			}
		})
	}
}

func TestCompactModuleEntries(t *testing.T) {
	tests := []struct {
		name      string
		entries   []ir.TopLevelEntry
		wantKinds []ir.TopLevelKind
	}{
		{
			name: "removes duplicates blanks and removed entries",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Raw: "@g = global i32 0"},
				{Kind: ir.TopBlank, Raw: ""},
				{Kind: ir.TopBlank, Raw: ""},
				{Kind: ir.TopFunction, Raw: "define i32 @f() {", Removed: true},
				{Kind: ir.TopBlank, Raw: ""},
				{Kind: ir.TopDeclare, Raw: "declare void @d()"},
				{Kind: ir.TopBlank, Raw: ""},
			},
			wantKinds: []ir.TopLevelKind{ir.TopGlobal, ir.TopBlank, ir.TopDeclare, ir.TopBlank},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: tt.entries}
			compactModuleEntries(m)

			var kinds []ir.TopLevelKind
			for _, e := range m.Entries {
				kinds = append(kinds, e.Kind)
			}
			for i, e := range m.Entries {
				if e.Removed {
					t.Errorf("entry %d should not be removed after compaction", i)
				}
			}
			if len(kinds) != len(tt.wantKinds) {
				t.Fatalf("got %d entries, want %d: %v", len(kinds), len(tt.wantKinds), kinds)
			}
			for i := range tt.wantKinds {
				if kinds[i] != tt.wantKinds[i] {
					t.Errorf("entry %d kind = %d, want %d", i, kinds[i], tt.wantKinds[i])
				}
			}
		})
	}
}

func TestPostOptScrub(t *testing.T) {
	tests := []struct {
		name    string
		ir      string
		want    string
		wantErr string
	}{
		{
			name: "unreachable terminator",
			ir:   "define i32 @prog() section \"xdp\" {\nentry:\n  unreachable\n}\n",
			want: "ret i32 0",
		},
		{
			name: "helper given a variable",
			ir: mapArgumentsGlobals + "define i32 @prog(ptr %key) section \"xdp\" {\nentry:\n" +
				"  %0 = call ptr inttoptr (i64 1 to ptr)(ptr @total, ptr %key)\n  unreachable\n}\n",
			wantErr: "bpf_map_lookup_elem is given variable total, not a map",
		},
		{
			name: "source file named by its directory's absolute path",
			ir: "define i32 @prog() section \"xdp\" !dbg !2 {\nentry:\n  ret i32 0\n}\n\n" +
				"!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)\n" +
				"!1 = !DIFile(filename: \"prog.go\", directory: \"/nonexistent/src/example.com/m/bpf\")\n" +
				"!2 = distinct !DISubprogram(name: \"main.prog\", scope: !1, file: !1, unit: !0, spFlags: DISPFlagDefinition)\n",
			want: `!DIFile(filename: "prog.go", directory: "example.com/m/bpf")`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			err = PostOptScrub(m, io.Discard)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("PostOptScrub() = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if out := ir.Serialize(m); !strings.Contains(out, tt.want) {
				t.Errorf("PostOptScrub() output lacks %q:\n%s", tt.want, out)
			}
		})
	}
}

func TestRewriteUnreachableModule(t *testing.T) {
	const replaced = "replaced 1 unreachable terminator(s)"
	tests := []struct {
		name       string
		retType    string
		section    string
		body       string
		wantRet    string
		wantNoTrap bool
		wantDiag   string
		wantErr    string
	}{
		{name: "void return replaces unreachable", retType: "void", body: "entry:\n  unreachable", wantRet: "ret void", wantDiag: replaced},
		{name: "i32 return replaces unreachable", retType: "i32", body: "entry:\n  unreachable", wantRet: "ret i32 0", wantDiag: replaced},
		{name: "ptr return replaces unreachable", retType: "ptr", body: "entry:\n  unreachable", wantRet: "ret ptr null", wantDiag: replaced},
		{name: "aggregate return replaces unreachable", retType: "{ i32, i1 }", body: "entry:\n  unreachable", wantRet: "ret { i32, i1 } zeroinitializer", wantDiag: replaced},
		{name: "named struct return replaces unreachable", retType: "%main.event", body: "entry:\n  unreachable", wantRet: "ret %main.event zeroinitializer", wantDiag: replaced},
		{name: "no unreachable is no-op", retType: "i32", body: "entry:\n  ret i32 0"},
		{
			name:       "strips llvm.trap call",
			retType:    "i32",
			body:       "entry:\n  tail call void @llvm.trap()\n  unreachable",
			wantRet:    "ret i32 0",
			wantNoTrap: true,
			wantDiag:   "replaced 2 unreachable terminator(s)",
		},
		{
			name:     "panic path in a program returns 0",
			retType:  "i32",
			section:  "xdp",
			body:     "entry:\n  call void @tinybpf.panic(), !dbg !5\n  unreachable",
			wantRet:  "ret i32 0",
			wantDiag: "1 panic path(s) end their program with a return of 0",
		},
		{
			name:    "panic path left in a subprogram",
			retType: "i32",
			section: ".text",
			body:    "entry:\n  call void @tinybpf.panic()\n  unreachable",
			wantErr: "function test_fn can panic, but it is not inlined into a program",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{
				Name:    "test_fn",
				RetType: tt.retType,
				Section: tt.section,
				Raw:     "define " + tt.retType + " @test_fn() {",
				BodyRaw: strings.Split(tt.body, "\n"),
			}
			trapDecl := &ir.Declare{Name: "llvm.trap", Raw: "declare void @llvm.trap()"}
			panicDecl := &ir.Declare{Name: panicCallee, Raw: panicDeclare}
			m := &ir.Module{
				Functions: []*ir.Function{fn},
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopDeclare, Declare: trapDecl, Raw: trapDecl.Raw},
					{Kind: ir.TopDeclare, Declare: panicDecl, Raw: panicDecl.Raw},
					{Kind: ir.TopFunction, Function: fn, Raw: fn.Raw},
				},
			}
			var buf bytes.Buffer
			err := rewriteUnreachableModule(m, &buf)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := buf.String(); tt.wantDiag == "" && got != "" || !strings.Contains(got, tt.wantDiag) {
				t.Errorf("diagnostic = %q, want %q", got, tt.wantDiag)
			}
			assertUnreachableRewritten(t, m, fn, tt.wantRet, tt.wantNoTrap)
		})
	}
}

// assertUnreachableRewritten checks that fn holds wantRet and, if wantNoTrap, no llvm.trap call, and that m no
// longer declares panicCallee.
func assertUnreachableRewritten(t *testing.T, m *ir.Module, fn *ir.Function, wantRet string, wantNoTrap bool) {
	t.Helper()
	ir.EnsureBlocks(fn)
	if wantRet != "" && !blockContainsRaw(fn, wantRet) {
		t.Errorf("expected instruction %q in function body", wantRet)
	}
	if wantNoTrap && blockContainsTrap(fn) {
		t.Error("llvm.trap call survived")
	}
	for _, e := range m.Entries {
		if e.Kind == ir.TopDeclare && !e.Removed && e.Declare.Name == panicCallee {
			t.Error("the panic declaration survived")
		}
	}
}

func blockContainsRaw(fn *ir.Function, want string) bool {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if strings.TrimSpace(inst.Raw) == want {
				return true
			}
		}
	}
	return false
}

func blockContainsTrap(fn *ir.Function) bool {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if isTrapCall(inst) {
				return true
			}
		}
	}
	return false
}
