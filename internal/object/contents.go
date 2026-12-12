package object

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
)

// Contents is what an object holds for a loader, as cilium/ebpf, which generated loaders load objects with, reads it.
type Contents struct {
	// Spec is the object as cilium/ebpf reads it.
	Spec *ebpf.CollectionSpec
	// Programs, Maps, and Variables name the object's programs, the maps it declares, and its variables, each sorted.
	// Maps leaves out the maps of the .data, .bss, and .rodata sections that hold the variables, whose names start
	// with a dot.
	Programs, Maps, Variables []string
	// Arch is the architecture of the kernels the object is for, such as "amd64", as tinybpf build records it, or empty
	// if the object records none.
	Arch string
}

// contentsOf returns what f, which cilium/ebpf reads as spec, holds for a loader.
func contentsOf(f *File, spec *ebpf.CollectionSpec) (*Contents, error) {
	arch, err := f.arch()
	if err != nil {
		return nil, err
	}
	c := &Contents{
		Spec:      spec,
		Programs:  slices.Sorted(maps.Keys(spec.Programs)),
		Variables: slices.Sorted(maps.Keys(spec.Variables)),
		Arch:      arch,
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		if !strings.HasPrefix(name, ".") {
			c.Maps = append(c.Maps, name)
		}
	}
	return c, nil
}

// ArchPrefix starts the string of an object's .comment section in which tinybpf build records the architecture of the
// kernels the object is for, as "tinybpf arch=amd64".
const ArchPrefix = "tinybpf arch="

// reGOARCH matches a GOARCH, as a build constraint names it.
var reGOARCH = regexp.MustCompile(`^[a-z][a-z0-9]*$`)

// arch returns the architecture that f records in its .comment section, or "" if it records none, as an object from
// another compiler or an older tinybpf does.
func (f *File) arch() (string, error) {
	data, err := f.section(".comment")
	if err != nil {
		return "", fmt.Errorf("reading the .comment section: %w", err)
	}
	for _, s := range strings.Split(string(data), "\x00") {
		arch, ok := strings.CutPrefix(s, ArchPrefix)
		if !ok {
			continue
		}
		if !reGOARCH.MatchString(arch) {
			return "", fmt.Errorf("the .comment section records architecture %q, which is no GOARCH", arch)
		}
		return arch, nil
	}
	return "", nil
}
