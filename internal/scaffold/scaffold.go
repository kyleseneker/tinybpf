// Package scaffold generates the file structure for a new tinybpf project.
package scaffold

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"go/token"
	"go/types"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/codegen"
	"github.com/kyleseneker/tinybpf/internal/files"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// Config holds settings for project scaffolding.
type Config struct {
	Dir     string
	Program string
	Stdout  io.Writer
}

type plannedFile struct {
	path    string
	content string
}

// Run generates a minimal tinybpf project skeleton in cfg.Dir.
func Run(cfg Config) error {
	if cfg.Stdout == nil {
		cfg.Stdout = io.Discard
	}
	if err := validateProgramName(cfg.Program); err != nil {
		return err
	}

	bpfDir := filepath.Join(cfg.Dir, "bpf")
	if err := os.MkdirAll(bpfDir, 0o755); err != nil {
		return fmt.Errorf("creating bpf directory: %w", err)
	}

	plan := buildPlan(cfg.Dir, bpfDir, cfg.Program)

	if err := checkCollisions(plan); err != nil {
		return err
	}
	return writePlannedFiles(cfg.Dir, cfg.Stdout, plan)
}

// buildPlan returns the list of files to create for a new project.
func buildPlan(dir, bpfDir, program string) []plannedFile {
	return []plannedFile{
		{filepath.Join(dir, tinybpf.ConfigFile), projectConfig(program)},
		{filepath.Join(bpfDir, program+".go"), programGo(program)},
		{filepath.Join(bpfDir, program+"_stub.go"), programStubGo()},
		{filepath.Join(dir, "gen.go"), genGo(program)},
		{filepath.Join(dir, "main.go"), mainGo(program)},
		{filepath.Join(dir, "Makefile"), makefile(program)},
	}
}

// checkCollisions returns an error if any planned file already exists on disk.
func checkCollisions(plan []plannedFile) error {
	for _, f := range plan {
		if _, err := os.Stat(f.path); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite", f.path)
		}
	}
	return nil
}

// writePlannedFiles writes each planned file to disk and logs its relative path.
func writePlannedFiles(baseDir string, out io.Writer, plan []plannedFile) error {
	for _, f := range plan {
		if err := files.Write(f.path, []byte(f.content)); err != nil {
			return fmt.Errorf("writing %s: %w", f.path, err)
		}
		rel, _ := filepath.Rel(baseDir, f.path)
		if rel == "" {
			rel = f.path
		}
		fmt.Fprintf(out, "  create %s\n", rel)
	}
	return nil
}

// reProgramName matches a name the kernel takes for a BPF program and Go for a function.
var reProgramName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// bpfPackageNames are the names the project's bpf package declares or imports besides the program's, and init, which
// Go gives a meaning.
var bpfPackageNames = []string{"main", "init", "events", "unsafe", "bpf"}

// loaderStructs are the structs that the loader's Objects embeds, which would hide the program's field in main.go.
var loaderStructs = []string{"Programs", "Maps", "Variables"}

// validateProgramName returns an error for a name the project could not build or generate a loader for, as its
// program's Go function, BPF program, source file, and loader field are named after it.
func validateProgramName(name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return errors.New("program name is required")
	case !reProgramName.MatchString(name):
		return fmt.Errorf("program name %q is not a name of ASCII letters, digits, and underscores", name)
	case token.IsKeyword(name) || types.Universe.Lookup(name) != nil:
		return fmt.Errorf("program name %q is one of Go's own", name)
	case slices.Contains(bpfPackageNames, name):
		return fmt.Errorf("program name %q is one the bpf package already has", name)
	case slices.Contains(loaderStructs, codegen.ExportedName(name)):
		return fmt.Errorf("program name %q gives the field %s, which the loader's Objects already has", name,
			codegen.ExportedName(name))
	case strings.HasPrefix(name, "tinygo_"):
		return fmt.Errorf("program name %q starts with tinygo_, as the functions that TinyGo itself exports do", name)
	case strings.HasSuffix(name, "_test") || !buildsForLinux(name+".go"):
		return fmt.Errorf("program name %q gives bpf/%s.go, a file Go leaves out of a build for Linux", name, name)
	}
	return codegen.CheckNames(&object.Contents{Programs: []string{name}, Maps: []string{"events"}})
}

// buildsForLinux reports whether Go builds a file of the given name for Linux on each architecture tinybpf builds
// for: not one whose name starts with _ or ends in another GOOS or GOARCH, such as x_windows.go or x_386.go.
func buildsForLinux(file string) bool {
	for _, arch := range []string{"amd64", "arm64"} {
		ctxt := build.Context{GOOS: "linux", GOARCH: arch, Compiler: "gc", OpenFile: func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("package main\n")), nil
		}}
		if ok, err := ctxt.MatchFile("bpf", file); err != nil || !ok {
			return false
		}
	}
	return true
}

// programGo returns the Go source template for the BPF program entry point.
func programGo(programName string) string {
	return `//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// events is a ring buffer map; tinybpf emits package-level bpf.MapDef variables as maps.
var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 24}

// ` + programName + ` is the BPF program entry point, attached to the execve tracepoint.
// Change its ELF section in tinybpf.json under build.programs.
//
//export ` + programName + `
func ` + programName + `(ctx unsafe.Pointer) int32 {
	pid := uint32(bpf.GetCurrentPidTgid() >> 32)
	bpf.RingbufOutput(unsafe.Pointer(&events), unsafe.Pointer(&pid), 4, 0)
	return 0
}

func main() {}
`
}

// programStubGo returns the stub source file used when building outside TinyGo.
func programStubGo() string {
	return `//go:build !tinygo

package main

func main() {}
`
}

// mainGo returns the userspace command that loads the program, attaches it to the default section's tracepoint,
// and prints each pid it reports; it uses the loader that tinybpf generate writes.
func mainGo(programName string) string {
	category, event := tracepointOf(defaultSection)
	return `// Command ` + programName + ` loads the BPF program built from bpf/, attaches it to the ` + event + `
// tracepoint, and prints the pid of each exec it reports. Run make build and make generate first; the
// generated loader embeds build/` + programName + `.bpf.o.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

func main() {
	if err := run(); err != nil {
		if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
			fmt.Fprintf(os.Stderr, "%+v\n", ve) // the kernel's log of the program it refused
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run loads and attaches the program, then prints its events until interrupted.
func run() error {
	objs, err := Load()
	if err != nil {
		return err
	}
	defer objs.Close()

	tp, err := link.Tracepoint("` + category + `", "` + event + `", objs.` + codegen.ExportedName(programName) + `, nil)
	if err != nil {
		return fmt.Errorf("attach tracepoint: %w", err)
	}
	defer func() { _ = tp.Close() }()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return fmt.Errorf("open ring buffer: %w", err)
	}
	defer func() { _ = rd.Close() }()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		_ = rd.Close()
	}()

	fmt.Println("tracing execs; press Ctrl+C to stop")
	for {
		record, err := rd.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read ring buffer: %w", err)
		}
		fmt.Printf("exec by pid %d\n", binary.NativeEndian.Uint32(record.RawSample))
	}
}
`
}

// tracepointOf splits a tracepoint section such as "tracepoint/syscalls/sys_enter_execve" into its category and
// event.
func tracepointOf(section string) (string, string) {
	parts := strings.SplitN(section, "/", 3)
	return parts[1], parts[2]
}

// genGo returns a gen.go file with go:generate directives that run tinybpf build and generate as a Go tool.
func genGo(programName string) string {
	return `//go:generate go tool tinybpf build --verbose ./bpf
//go:generate go tool tinybpf generate --package main build/` + programName + `.bpf.o

package main
`
}

// makefile returns a Makefile template that runs tinybpf build and generate, as a Go tool unless TINYBPF is set.
func makefile(programName string) string {
	return `.PHONY: build generate clean

# tinybpf runs as a Go tool (go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf); set TINYBPF=tinybpf to use
# a tinybpf on PATH instead. make can't see all the object is built from, such as the bpf package and tinybpf itself,
# so build always runs tinybpf, which caches its work.
TINYBPF   ?= go tool tinybpf
BUILD_DIR := build
BPF_OBJ   := $(BUILD_DIR)/` + programName + `.bpf.o

build:
	$(TINYBPF) build --verbose ./bpf

generate: build
	$(TINYBPF) generate --package main $(BPF_OBJ)

clean:
	rm -rf $(BUILD_DIR)
`
}

// defaultSection is the section a new project's program is built for: the execve tracepoint, which every kernel
// has, so the scaffolded program loads and reports each exec's pid without changes.
const defaultSection = "tracepoint/syscalls/sys_enter_execve"

// projectConfig returns the tinybpf.json of a new project.
func projectConfig(programName string) string {
	data, _ := json.MarshalIndent(tinybpf.Config{
		Output:   "build/" + programName + ".bpf.o",
		Programs: map[string]string{programName: defaultSection},
	}, "", "  ")
	return string(data) + "\n"
}
