package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// recorder is a testing.TB that records what Golden reports, without failing the test.
type recorder struct {
	testing.TB
	reports []string
}

func (r *recorder) Helper() {}

func (r *recorder) Fatal(args ...any) { r.reports = append(r.reports, fmt.Sprint(args...)) }

func (r *recorder) Fatalf(format string, args ...any) {
	r.reports = append(r.reports, fmt.Sprintf(format, args...))
}

func (r *recorder) Errorf(format string, args ...any) {
	r.reports = append(r.reports, fmt.Sprintf(format, args...))
}

func TestGolden(t *testing.T) {
	tests := []struct {
		name      string
		golden    string // the golden file's content; none if ""
		got       string
		update    string // UPDATE's value
		wantFile  string // the golden file's content after
		wantError string // a substring of what Golden reports; nothing if ""
	}{
		{name: "the same", golden: "a\nb\n", got: "a\nb\n", wantFile: "a\nb\n"},
		{name: "different", golden: "a\nb\n", got: "a\nc\n", wantFile: "a\nb\n",
			wantError: "is out of date, which the test rewrites with UPDATE=1:\n-b\n+c\n"},
		{name: "missing", got: "a\n", wantError: "the test writes it with UPDATE=1"},
		{name: "rewritten with UPDATE", golden: "a\nb\n", got: "a\nc\n", update: "1", wantFile: "a\nc\n"},
		{name: "written with UPDATE", got: "a\n", update: "1", wantFile: "a\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			golden := filepath.Join(t.TempDir(), "x.manifest")
			if tt.golden != "" {
				WriteFile(t, filepath.Dir(golden), filepath.Base(golden), tt.golden)
			}
			t.Setenv("UPDATE", tt.update)
			r := &recorder{TB: t}
			Golden(r, golden, tt.got)
			if got := strings.Join(r.reports, "\n"); tt.wantError == "" && got != "" ||
				!strings.Contains(got, tt.wantError) {
				t.Errorf("Golden reported %q, want %q", got, tt.wantError)
			}
			if data, _ := os.ReadFile(golden); string(data) != tt.wantFile {
				t.Errorf("golden file = %q, want %q", data, tt.wantFile)
			}
		})
	}
}

func TestManifest(t *testing.T) {
	hash := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	tests := []struct {
		name string
		spec *ebpf.CollectionSpec
		want string
	}{
		{
			name: "a program that looks up a map and calls a kfunc",
			spec: &ebpf.CollectionSpec{
				Maps: map[string]*ebpf.MapSpec{"m": hash},
				Programs: map[string]*ebpf.ProgramSpec{"p": {SectionName: "xdp", Type: ebpf.XDP, Instructions: asm.Instructions{
					asm.LoadMapPtr(asm.R1, 0).WithReference("m"),
					asm.FnMapLookupElem.Call(),
					asm.Call.Label("bpf_kfunc"),
					asm.Return(),
				}}},
			},
			want: "program p\n\tsection xdp\n\ttype XDP\n\thelpers FnMapLookupElem\n\tkfuncs bpf_kfunc\n\tmaps m\n" +
				"map m\n\ttype Hash\n\tkey 4\n\tvalue 8\n\tmax entries 1\n",
		},
		{
			name: "a map of maps, pinned",
			spec: &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"outer": {Type: ebpf.HashOfMaps, KeySize: 4,
				ValueSize: 4, MaxEntries: 2, Pinning: ebpf.PinByName, InnerMap: hash}}},
			want: "map outer\n\ttype HashOfMaps\n\tkey 4\n\tvalue 4\n\tmax entries 2\n\tpinning 1\n\tinner map\n" +
				"\t\ttype Hash\n\t\tkey 4\n\t\tvalue 8\n\t\tmax entries 1\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Manifest(tt.spec); got != tt.want {
				t.Errorf("Manifest =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestLineDiff(t *testing.T) {
	tests := []struct {
		name, want, got, diff string
	}{
		{"the same", "a\nb", "a\nb", ""},
		{"a changed line", "a\nb", "a\nc", "-b\n+c\n"},
		{"a new line", "a", "a\nb", "+b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LineDiff(tt.want, tt.got); got != tt.diff {
				t.Errorf("LineDiff(%q, %q) = %q, want %q", tt.want, tt.got, got, tt.diff)
			}
		})
	}
}
