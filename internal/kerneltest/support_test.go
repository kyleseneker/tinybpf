package kerneltest

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/progtype"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// repository is what the support matrix's links to examples and programs start with.
const repository = "https://github.com/kyleseneker/tinybpf/"

// unloaded says why no program here is in a section.
var unloaded = map[string]string{
	"fsession":   "cilium/ebpf v0.22.0 can't load it",
	"fsession.s": "cilium/ebpf v0.22.0 can't load it",
	"lirc_mode2": "Ubuntu's kernels, which the tests run on, are built without it",
	"lsm_cgroup": "cilium/ebpf v0.22.0 can't load it",
}

var (
	// reSection matches the section of a program in an example's manifest.
	reSection = regexp.MustCompile(`(?m)^program .*\n\tsection (\S+)$`)
	// reFunction matches the name of a function in testdata/kernel, such as a program.
	reFunction = regexp.MustCompile(`(?m)^func (\w+)\(`)
	// reSections matches the support matrix's table of sections.
	reSections = regexp.MustCompile(`(?m)^\| Section \| Support \|.*\n(\|.*\n)+`)
)

// TestSupportMatrix checks docs/support-matrix.md's table of sections, which UPDATE=1 rewrites, against what runs a
// program in each: an example, whose smoke check does, or a program in testdata/kernel, which this package tests or only
// loads.
func TestSupportMatrix(t *testing.T) {
	if os.Getenv("TINYBPF_KERNEL") != "" {
		t.Skip("the kernel tests run without the docs")
	}
	root := filepath.Join("..", "..")
	examples := exampleSections(t, root)
	tested, loaded := programSections(t, root)

	var table strings.Builder
	table.WriteString("| Section | Support | Programs |\n|---------|---------|----------|\n")
	for _, typ := range slices.Sorted(maps.Keys(progtype.Types)) {
		support, programs := "Tested", examples[typ]
		if programs == nil {
			programs = tested[typ]
		}
		if programs == nil {
			support, programs = "Loads", loaded[typ]
		}
		reason := unloaded[typ]
		switch {
		case programs == nil && reason == "":
			t.Errorf("no program is in section %s: add one to testdata/kernel", typ)
		case programs != nil && reason != "":
			t.Errorf("unloaded has section %s, which %v are in", typ, programs)
		case programs == nil:
			support, programs = "Accepted", []string{reason}
		}
		slices.Sort(programs)
		fmt.Fprintf(&table, "| `%s` | %s | %s |\n", typ, support, strings.Join(programs, ", "))
	}

	page := filepath.Join(root, "docs", "support-matrix.md")
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(reSections.FindAll(data, -1)); n != 1 {
		t.Fatalf("%s has %d tables of sections, want 1", page, n)
	}
	testutil.Golden(t, page, reSections.ReplaceAllLiteralString(string(data), table.String()))
}

// exampleSections returns links to the examples that have a program in each type's section, from their manifests.
func exampleSections(t *testing.T, root string) map[string][]string {
	t.Helper()
	manifests, err := filepath.Glob(filepath.Join(root, "testdata", "examples", "*.manifest"))
	if err != nil || len(manifests) == 0 {
		t.Fatalf("no manifests: %v", err)
	}
	sections := make(map[string][]string)
	for _, manifest := range manifests {
		name := strings.TrimSuffix(filepath.Base(manifest), ".manifest")
		if _, err := os.Stat(filepath.Join(root, "examples", name, "scripts", "smoke.sh")); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(manifest)
		if err != nil {
			t.Fatal(err)
		}
		link := fmt.Sprintf("[%s](%stree/main/examples/%s)", name, repository, name)
		for _, match := range reSection.FindAllSubmatch(data, -1) {
			if typ := progtype.Of(string(match[1])); !slices.Contains(sections[typ], link) {
				sections[typ] = append(sections[typ], link)
			}
		}
	}
	return sections
}

// programSections returns links to the programs in testdata/kernel that are in each type's section: those this package
// tests, and those it only loads.
func programSections(t *testing.T, root string) (tested, loaded map[string][]string) {
	t.Helper()
	tested, loaded = make(map[string][]string), make(map[string][]string)
	files := programFiles(t, root)
	add := func(to map[string][]string, name, section string) {
		if files[name] == "" {
			t.Errorf("no file in testdata/kernel has %s", name)
		}
		typ := progtype.Of(section)
		to[typ] = append(to[typ], fmt.Sprintf("[`%s`](%sblob/main/testdata/kernel/%s)", name, repository, files[name]))
	}
	for _, programs := range []map[string]program{programs, hooks} {
		for name, p := range programs {
			if p.check != nil {
				add(tested, name, p.section)
			} else {
				add(loaded, name, p.section)
			}
		}
	}
	for name, section := range parts {
		add(tested, name, section)
	}
	return tested, loaded
}

// programFiles returns the name of the file in testdata/kernel that has each program.
func programFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	sources, err := filepath.Glob(filepath.Join(root, "testdata", "kernel", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range reFunction.FindAllSubmatch(data, -1) {
			files[string(match[1])] = filepath.Base(source)
		}
	}
	return files
}
