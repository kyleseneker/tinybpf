package pipeline

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// embeddedBitcode is what the objects these tests extract bitcode from embed.
var embeddedBitcode = []byte("BC\xc0\xde\x35")

// bitcodeObject returns the bytes of an object that embeds embeddedBitcode.
func bitcodeObject(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(llvmtest.Object(t, testutil.EmbeddedBitcodeIR(embeddedBitcode)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// fakeAr writes an llvm-ar to dir for archives that are lists of member names, one a line. It prints each member from
// members, and fails to print one members lacks, and to extract any.
func fakeAr(t *testing.T, dir string, members map[string][]byte) string {
	t.Helper()
	store := filepath.Join(dir, "members")
	if err := os.MkdirAll(store, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range members {
		testutil.WriteFile(t, store, name, data)
	}
	return testutil.MakeFakeTool(t, dir, "llvm-ar",
		fmt.Sprintf(`case "$1" in t) cat "$2";; p) cat %q/"$3";; *) exit 1;; esac`, store))
}

// archive returns an archive, for fakeAr, of the members named names.
func archive(names ...string) []byte {
	return []byte(strings.Join(names, "\n") + "\n")
}

// realArchive returns an archive that llvm-ar reads, of members, each a name and its contents.
func realArchive(members ...[2]string) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range members {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n%s", m[0]+"/", 0, 0, 0, "644", len(m[1]), m[1])
		if len(m[1])%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// checkInputErr fails t unless err is from stage input and contains want, and has hint, if it isn't empty.
func checkInputErr(t *testing.T, err error, want, hint string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) || !diag.IsStage(err, diag.StageInput) {
		t.Fatalf("error = %v, want one from stage input containing %q", err, want)
	}
	if hint != "" && !strings.Contains(err.Error(), "\nhint: "+hint) {
		t.Fatalf("error = %v, want hint %q", err, hint)
	}
}

func TestKindOf(t *testing.T) {
	tests := []struct {
		path, name string
		want       inputKind
		wantErr    string
	}{
		{path: "prog.ll", want: moduleInput},
		{path: "prog.bc", want: moduleInput},
		{path: "PROG.BC", want: moduleInput},
		{path: "prog.o", want: objectInput},
		{path: "lib.a", want: archiveInput},
		{path: "work/0_lib.a_1_prog.o", name: "lib.a(prog.o)", want: objectInput},
		{path: "prog.txt", wantErr: `unsupported input format "prog.txt"`},
		{path: "prog.go", wantErr: `unsupported input format "prog.go"`},
		{path: "prog", wantErr: `unsupported input format "prog"`},
		{path: "work/0_lib.a_1_readme", name: "lib.a(readme)", wantErr: `unsupported input format "lib.a(readme)"`},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			in := input{path: tt.path, name: cmp.Or(tt.name, tt.path)}
			got, err := kindOf(in)
			if tt.wantErr != "" {
				checkInputErr(t, err, tt.wantErr, "")
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("kindOf(%+v) = %v, %v; want %v", in, got, err, tt.want)
			}
		})
	}
}

func TestNormalizeInputs(t *testing.T) {
	tests := []struct {
		name string
		jobs int
		// inputs writes the inputs to dir, and returns them and the modules, under work, they resolve to.
		inputs  func(t *testing.T, dir, work string) (inputs, want []string, tools llvm.Tools)
		wantErr []string
	}{
		{
			name: "modules as they are, in order, several at once",
			jobs: 4,
			inputs: func(t *testing.T, dir, _ string) ([]string, []string, llvm.Tools) {
				t.Helper()
				var inputs []string
				for i := range 10 {
					inputs = append(inputs, testutil.WriteFile(t, dir, fmt.Sprintf("%02d.bc", i), []byte("BC")))
				}
				return inputs, inputs, llvm.Tools{}
			},
		},
		{
			name: "a module, an object's bitcode, and an archive's members, one at a time",
			jobs: 1,
			inputs: func(t *testing.T, dir, work string) ([]string, []string, llvm.Tools) {
				t.Helper()
				ar := fakeAr(t, dir, map[string][]byte{"x.bc": []byte("BC"), "y.o": bitcodeObject(t)})
				inputs := []string{
					testutil.WriteFile(t, dir, "a.ll", []byte("target triple = \"bpf\"\n")),
					testutil.WriteFile(t, dir, "prog.o", bitcodeObject(t)),
					testutil.WriteFile(t, dir, "lib.a", archive("x.bc", "y.o")),
				}
				want := []string{inputs[0], filepath.Join(work, "1_prog.o.bc"), filepath.Join(work, "2_lib.a_0_x.bc"),
					filepath.Join(work, "2_lib.a_1_y.o.bc")}
				return inputs, want, llvm.Tools{LLVMAr: ar}
			},
		},
		{
			name: "archives of the same name, each its own members",
			jobs: 2,
			inputs: func(t *testing.T, dir, work string) ([]string, []string, llvm.Tools) {
				t.Helper()
				ar := fakeAr(t, dir, map[string][]byte{"x.bc": []byte("BC")})
				var inputs []string
				for _, sub := range []string{"a", "b"} {
					if err := os.Mkdir(filepath.Join(dir, sub), 0o750); err != nil {
						t.Fatal(err)
					}
					inputs = append(inputs, testutil.WriteFile(t, filepath.Join(dir, sub), "lib.a", archive("x.bc")))
				}
				return inputs, []string{filepath.Join(work, "0_lib.a_0_x.bc"), filepath.Join(work, "1_lib.a_0_x.bc")},
					llvm.Tools{LLVMAr: ar}
			},
		},
		{
			name: "every input it cannot resolve, one at a time",
			jobs: 1,
			inputs: func(t *testing.T, dir, _ string) ([]string, []string, llvm.Tools) {
				t.Helper()
				return []string{
					testutil.WriteFile(t, dir, "bad.o", []byte("no object")),
					testutil.WriteFile(t, dir, "good.ll", []byte("target triple = \"bpf\"\n")),
					testutil.WriteFile(t, dir, "lib.a", archive("x.bc")),
				}, nil, llvm.Tools{}
			},
			wantErr: []string{"bad.o as an ELF object", `lib.a" requires llvm-ar`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, work := t.TempDir(), t.TempDir()
			inputs, want, tools := tt.inputs(t, dir, work)
			rc := &runContext{ctx: context.Background(), cfg: Config{Timeout: 5 * time.Second, Jobs: tt.jobs, Tools: tools},
				workDir: work}
			got, err := rc.normalizeInputs(inputs)
			if tt.wantErr != nil {
				for _, w := range tt.wantErr {
					if err == nil || !strings.Contains(err.Error(), w) {
						t.Errorf("normalizeInputs error = %v, want one containing %q", err, w)
					}
				}
				if !diag.IsStage(err, diag.StageInput) {
					t.Errorf("normalizeInputs error %v is not from stage input", err)
				}
				return
			}
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("normalizeInputs = %q, %v; want %q", got, err, want)
			}
		})
	}
}

func TestFileArg(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"prog.ll", "prog.ll"},
		{"/src/-x.ll", "/src/-x.ll"},
		{"-x.ll", "./-x.ll"},
		{"@x.ll", "./@x.ll"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := fileArg(tt.path); got != tt.want {
				t.Errorf("fileArg(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

func TestExpandArchive(t *testing.T) {
	members := map[string][]byte{
		"x.bc":       []byte("BC"),
		"y.o":        nil, // set to bitcodeObject's below
		"inner.a":    archive("x.bc"),
		"readme.txt": []byte("text"),
		"bad.o":      []byte("no object"),
	}
	tests := []struct {
		name    string
		archive []byte
		tools   func(t *testing.T, dir string) llvm.Tools
		badWork bool
		want    []string // the modules' names in the work dir
		holding []string // what those modules hold, if not nil
		wantErr string
	}{
		{
			name:    "a module and an object's bitcode",
			archive: archive("x.bc", "y.o"),
			want:    []string{"0_lib.a_0_x.bc", "0_lib.a_1_y.o.bc"},
		},
		{
			name:    "an archive's members",
			archive: archive("inner.a"),
			want:    []string{"0_lib.a_0_inner.a_0_x.bc"},
		},
		{
			name:    "past empty lines",
			archive: []byte("x.bc\n\ny.o\n"),
			want:    []string{"0_lib.a_0_x.bc", "0_lib.a_2_y.o.bc"},
		},
		{
			name:    "members of the same name, each its own contents",
			archive: realArchive([2]string{"x.ll", "; one"}, [2]string{"y.ll", "; two"}, [2]string{"x.ll", "; three"}),
			tools: func(t *testing.T, _ string) llvm.Tools {
				t.Helper()
				return llvm.Tools{LLVMAr: llvmtest.Tool(t, "llvm-ar")}
			},
			want:    []string{"0_lib.a_0_x.ll", "0_lib.a_1_y.ll", "0_lib.a_2_x.ll"},
			holding: []string{"; one", "; two", "; three"},
		},
		{
			name:    "a member of a repeated name that llvm-ar cannot extract",
			archive: archive("x.bc", "x.bc"),
			wantErr: "llvm-ar failed",
		},
		{
			name:    "a member llvm-ar would read as an option",
			archive: archive("x.bc", "--output=dir.bc"),
			wantErr: `lib.a has a member named "--output=dir.bc"`,
		},
		{
			name:    "a member llvm-ar would read as a file of arguments",
			archive: archive("x.bc", "@args.bc"),
			wantErr: `lib.a has a member named "@args.bc"`,
		},
		{
			name:    "a member no input can be",
			archive: archive("x.bc", "readme.txt"),
			wantErr: `unsupported input format "lib.a(readme.txt)"`,
		},
		{
			name:    "a member object without bitcode",
			archive: archive("bad.o"),
			wantErr: "reading lib.a(bad.o) as an ELF object",
		},
		{
			name:    "no members",
			archive: []byte{},
			wantErr: `archive "lib.a" has no members`,
		},
		{
			name:    "a member llvm-ar cannot print",
			archive: archive("missing.bc"),
			wantErr: "llvm-ar failed",
		},
		{
			name:    "a work dir it cannot write to",
			archive: archive("x.bc"),
			badWork: true,
			wantErr: "writing lib.a(x.bc)",
		},
		{
			name:    "no llvm-ar",
			archive: archive("x.bc"),
			tools:   func(*testing.T, string) llvm.Tools { return llvm.Tools{} },
			wantErr: `archive input "lib.a" requires llvm-ar`,
		},
		{
			name:    "an archive llvm-ar cannot list",
			archive: archive("x.bc"),
			tools: func(t *testing.T, dir string) llvm.Tools {
				t.Helper()
				return llvm.Tools{LLVMAr: testutil.MakeFakeTool(t, dir, "llvm-ar", "echo bad archive >&2; exit 1")}
			},
			wantErr: "llvm-ar failed",
		},
	}
	members["y.o"] = bitcodeObject(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, work := t.TempDir(), t.TempDir()
			tools := llvm.Tools{LLVMAr: fakeAr(t, dir, members)}
			if tt.tools != nil {
				tools = tt.tools(t, t.TempDir())
			}
			if tt.badWork {
				work = testutil.BadPath("work")
			}
			in := input{path: testutil.WriteFile(t, dir, "lib.a", tt.archive), name: "lib.a", work: "0_lib.a"}
			rc := &runContext{ctx: context.Background(), cfg: Config{Timeout: 5 * time.Second, Tools: tools}, workDir: work}
			got, err := rc.expandArchive(in)
			if tt.wantErr != "" {
				checkInputErr(t, err, tt.wantErr, "")
				return
			}
			var want []string
			for _, w := range tt.want {
				want = append(want, filepath.Join(work, w))
			}
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("expandArchive = %q, %v; want %q", got, err, want)
			}
			for i, holds := range tt.holding {
				if data, err := os.ReadFile(got[i]); err != nil || string(data) != holds {
					t.Errorf("%s holds %q, %v; want %q", got[i], data, err, holds)
				}
			}
		})
	}
}

func TestExtractBitcode(t *testing.T) {
	tests := []struct {
		name     string
		data     func(t *testing.T) []byte // nil for no file
		badWork  bool
		wantSelf bool // the object is the module
		wantErr  string
		wantHint string
	}{
		{name: "an object's .llvmbc", data: bitcodeObject},
		{
			name:     "bitcode, as clang -flto writes",
			data:     func(*testing.T) []byte { return []byte("BC\xc0\xde\x35\x14") },
			wantSelf: true,
		},
		{
			name:     "bitcode in Darwin's wrapper",
			data:     func(*testing.T) []byte { return []byte{0xde, 0xc0, 0x17, 0x0b, 0, 0} },
			wantSelf: true,
		},
		{
			name:     "an object without .llvmbc",
			data:     func(*testing.T) []byte { return testutil.ELF{}.Bytes() },
			wantErr:  "reading lib.a(prog.o): it has no LLVM bitcode in a .llvmbc section",
			wantHint: bitcodeHint,
		},
		{
			name:     "neither an object nor bitcode",
			data:     func(*testing.T) []byte { return []byte("no object") },
			wantErr:  "reading lib.a(prog.o) as an ELF object",
			wantHint: bitcodeHint,
		},
		{name: "no file", wantErr: "reading lib.a(prog.o): open"},
		{name: "a work dir it cannot write to", data: bitcodeObject, badWork: true, wantErr: "writing the bitcode of lib.a(prog.o)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, work := t.TempDir(), t.TempDir()
			in := input{path: filepath.Join(dir, "prog.o"), name: "lib.a(prog.o)", work: "0_lib.a_1_prog.o"}
			if tt.data != nil {
				testutil.WriteFile(t, dir, "prog.o", tt.data(t))
			}
			if tt.badWork {
				work = testutil.BadPath("work")
			}
			got, err := extractBitcode(in, work)
			if tt.wantErr != "" {
				checkInputErr(t, err, tt.wantErr, tt.wantHint)
				return
			}
			want, wantData := filepath.Join(work, "0_lib.a_1_prog.o.bc"), embeddedBitcode
			if tt.wantSelf {
				want, wantData = in.path, tt.data(t)
			}
			data, readErr := os.ReadFile(got)
			if err != nil || got != want || readErr != nil || !bytes.Equal(data, wantData) {
				t.Fatalf("extractBitcode = %q, %v, holding %q (%v); want %s, holding %q", got, err, data, readErr, want,
					wantData)
			}
		})
	}
}

func TestSanitizeName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"foo/bar", "foo_bar"},
		{"foo\\bar", "foo_bar"},
		{"foo bar", "foo_bar"},
		{"simple", "simple"},
	}
	for _, tt := range tests {
		if got := sanitizeName(tt.in); got != tt.want {
			t.Errorf("sanitizeName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
