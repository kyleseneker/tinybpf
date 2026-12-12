package object

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
)

// commentObject returns a BPF object that llc builds with comments, the strings of its .comment section, and without
// one if there are none. It skips t without llc.
func commentObject(t *testing.T, comments ...string) *File {
	t.Helper()
	var ir strings.Builder
	if len(comments) > 0 {
		ir.WriteString("module asm \".section .comment,\\22MS\\22,@progbits,1\"\n")
	}
	for _, c := range comments {
		fmt.Fprintf(&ir, "module asm \".asciz \\22%s\\22\"\n", c)
	}
	ir.WriteString("define i32 @prog(ptr %ctx) section \"xdp\" {\n  ret i32 2\n}\n")
	f, err := Read(llvmtest.Object(t, ir.String()))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestContentsOf(t *testing.T) {
	tests := []struct {
		name    string
		spec    *ebpf.CollectionSpec
		comment string // the object's .comment section's string; "" for none
		want    *Contents
		wantErr string
	}{
		{
			name: "programs, maps, and variables, sorted, without the maps of data sections",
			spec: &ebpf.CollectionSpec{
				Programs:  map[string]*ebpf.ProgramSpec{"xdp_filter": {}, "kprobe_openat": {}},
				Maps:      map[string]*ebpf.MapSpec{"events": {}, "blocklist": {}, ".bss": {}, ".rodata": {}},
				Variables: map[string]*ebpf.VariableSpec{"targUID": {}, "maxArgs": {}},
			},
			want: &Contents{
				Programs:  []string{"kprobe_openat", "xdp_filter"},
				Maps:      []string{"blocklist", "events"},
				Variables: []string{"maxArgs", "targUID"},
			},
		},
		{
			name:    "the architecture the object records",
			spec:    &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"prog": {}}},
			comment: "tinybpf arch=arm64",
			want:    &Contents{Programs: []string{"prog"}, Arch: "arm64"},
		},
		{
			name:    "an architecture that is no GOARCH",
			spec:    &ebpf.CollectionSpec{},
			comment: "tinybpf arch=amd64 x",
			wantErr: `records architecture "amd64 x", which is no GOARCH`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var comments []string
			if tt.comment != "" {
				comments = append(comments, tt.comment)
			}
			got, err := contentsOf(commentObject(t, comments...), tt.spec)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("contentsOf() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.want.Spec = tt.spec
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("contentsOf() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestFileArch(t *testing.T) {
	tests := []struct {
		name     string
		comments []string
		want     string
		wantErr  string
	}{
		{name: "amd64", comments: []string{"tinybpf arch=amd64"}, want: "amd64"},
		{name: "arm64, after another compiler's name", comments: []string{"clang version 22.1.0", "tinybpf arch=arm64"}, want: "arm64"},
		{name: "none, without a .comment section"},
		{name: "none, in another compiler's .comment section", comments: []string{"clang version 22.1.0"}},
		{name: "a value that is no GOARCH", comments: []string{"tinybpf arch=amd64 x"}, wantErr: `records architecture "amd64 x", which is no GOARCH`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := commentObject(t, tt.comments...).arch()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("arch() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("arch() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}
