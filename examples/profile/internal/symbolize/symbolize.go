// Package symbolize resolves stack addresses to function names: kernel addresses from /proc/kallsyms, and a
// process's addresses from the symbols and DWARF line tables of the ELF files it maps.
package symbolize

import (
	"bufio"
	"debug/dwarf"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Symbol is the function containing an address.
type Symbol struct {
	Name    string
	Addr    uint64 // start of the function
	Offset  uint64 // address minus Addr
	File    string // source file reached in the function, when DWARF line info is present
	Line    int
	Inlined []Inlined // functions inlined at the address, outermost first
}

// Inlined is a function inlined at an address, with the source line reached in it: the call of the next inlined
// function, or the address's own line for the innermost.
type Inlined struct {
	Name string
	File string
	Line int
}

// symbol is a function start address and name.
type symbol struct {
	addr, size uint64
	name       string
}

// lookup returns the symbol containing addr in syms, which are sorted by address; a symbol without a size
// extends to the next one.
func lookup(syms []symbol, addr uint64) (symbol, bool) {
	i := sort.Search(len(syms), func(i int) bool { return syms[i].addr > addr }) - 1
	if i < 0 || (syms[i].size > 0 && addr >= syms[i].addr+syms[i].size) {
		return symbol{}, false
	}
	return syms[i], true
}

// Kernel resolves kernel addresses.
type Kernel struct {
	syms []symbol
}

// NewKernel reads the kernel's text symbols from /proc/kallsyms, which lists real addresses only to root.
func NewKernel() (*Kernel, error) {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	k := &Kernel{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || !strings.ContainsAny(fields[1], "tTwW") {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		k.syms = append(k.syms, symbol{addr: addr, name: fields[2]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(k.syms, func(i, j int) bool { return k.syms[i].addr < k.syms[j].addr })
	return k, nil
}

// Symbolize returns the kernel function containing addr.
func (k *Kernel) Symbolize(addr uint64) (Symbol, bool) {
	s, ok := lookup(k.syms, addr)
	if !ok {
		return Symbol{}, false
	}
	return Symbol{Name: s.name, Addr: s.addr, Offset: addr - s.addr}, true
}

// mapping is an executable file mapping from /proc/<pid>/maps.
type mapping struct {
	start, end, offset uint64
	path               string
}

// Process resolves one process's user addresses.
type Process struct {
	pid   int
	maps  []mapping
	files map[string]*elfFile
}

// NewProcess reads the file mappings of process pid; it fails once the process has exited.
func NewProcess(pid int, files map[string]*elfFile) (*Process, error) {
	maps, err := readMaps(pid)
	if err != nil {
		return nil, err
	}
	return &Process{pid: pid, maps: maps, files: files}, nil
}

// covers reports whether one of the process's mappings contains addr.
func (p *Process) covers(addr uint64) bool {
	for _, m := range p.maps {
		if addr >= m.start && addr < m.end {
			return true
		}
	}
	return false
}

// Symbolize returns the function containing addr in the file mapped there.
func (p *Process) Symbolize(addr uint64) (Symbol, bool) {
	for _, m := range p.maps {
		if addr < m.start || addr >= m.end {
			continue
		}
		f, ok := p.files[m.path]
		if !ok {
			f, _ = openELF(filepath.Join("/proc", strconv.Itoa(p.pid), "root", m.path))
			p.files[m.path] = f
		}
		if f == nil {
			return Symbol{}, false
		}
		return f.symbolize(addr - m.start + m.offset)
	}
	return Symbol{}, false
}

// readMaps returns the executable file mappings of process pid.
func readMaps(pid int) ([]mapping, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var maps []mapping
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// 55d1c2a00000-55d1c2b4a000 r-xp 00200000 08:01 1234 /usr/bin/burn
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || !strings.Contains(fields[1], "x") || !strings.HasPrefix(fields[5], "/") {
			continue
		}
		lo, hi, _ := strings.Cut(fields[0], "-")
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		offset, err3 := strconv.ParseUint(fields[2], 16, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		maps = append(maps, mapping{start: start, end: end, offset: offset, path: fields[5]})
	}
	return maps, sc.Err()
}

// elfFile is the symbol and line information of one mapped file.
type elfFile struct {
	progs []elf.ProgHeader
	syms  []symbol
	dwarf *dwarf.Data
}

// openELF reads the loadable segments, function symbols, and DWARF data of the ELF file at path.
func openELF(path string) (*elfFile, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	ef := &elfFile{}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			ef.progs = append(ef.progs, p.ProgHeader)
		}
	}
	for _, read := range []func() ([]elf.Symbol, error){f.Symbols, f.DynamicSymbols} {
		syms, _ := read()
		for _, s := range syms {
			if elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Value != 0 {
				ef.syms = append(ef.syms, symbol{addr: s.Value, size: s.Size, name: s.Name})
			}
		}
	}
	sort.Slice(ef.syms, func(i, j int) bool { return ef.syms[i].addr < ef.syms[j].addr })
	ef.dwarf, _ = f.DWARF()
	return ef, nil
}

// symbolize returns the function at file offset off, with its source line when the file has DWARF.
func (f *elfFile) symbolize(off uint64) (Symbol, bool) {
	for _, p := range f.progs {
		if off < p.Off || off >= p.Off+p.Filesz {
			continue
		}
		vaddr := p.Vaddr + off - p.Off
		s, ok := lookup(f.syms, vaddr)
		if !ok {
			return Symbol{}, false
		}
		sym := Symbol{Name: s.name, Addr: s.addr, Offset: vaddr - s.addr}
		f.source(vaddr, &sym)
		return sym, true
	}
	return Symbol{}, false
}

// source fills in sym's source line and inlined functions from the DWARF data, when the file has it. The line
// table gives the innermost line; each inlined subroutine entry gives the call site in the function around it.
func (f *elfFile) source(vaddr uint64, sym *Symbol) {
	if f.dwarf == nil {
		return
	}
	r := f.dwarf.Reader()
	cu, err := r.SeekPC(vaddr)
	if err != nil {
		return
	}
	var files []*dwarf.LineFile
	if lr, err := f.dwarf.LineReader(cu); err == nil && lr != nil {
		files = lr.Files()
		var entry dwarf.LineEntry
		if lr.SeekPC(vaddr, &entry) == nil && entry.File != nil {
			sym.File, sym.Line = entry.File.Name, entry.Line
		}
	}
	calls := f.inlinedCalls(r, vaddr)
	if len(calls) == 0 {
		return
	}
	file, line := sym.File, sym.Line
	sym.File, sym.Line = callSite(calls[0], files)
	for i, call := range calls {
		in := Inlined{Name: f.originName(call), File: file, Line: line}
		if i+1 < len(calls) {
			in.File, in.Line = callSite(calls[i+1], files)
		}
		sym.Inlined = append(sym.Inlined, in)
	}
}

// inlinedCalls reads on from a compilation unit entry to the subprogram containing vaddr and returns the inlined
// subroutines containing it, outermost first.
func (f *elfFile) inlinedCalls(r *dwarf.Reader, vaddr uint64) []*dwarf.Entry {
	var calls []*dwarf.Entry
	level, subLevel := 0, -1
	for {
		e, err := r.Next()
		if err != nil || e == nil {
			return calls
		}
		if e.Tag == 0 {
			level--
			if level < 0 || level == subLevel {
				return calls
			}
			continue
		}
		if !f.contains(e, vaddr) {
			if e.Children {
				r.SkipChildren()
			}
			continue
		}
		switch e.Tag {
		case dwarf.TagSubprogram:
			subLevel = level
		case dwarf.TagInlinedSubroutine:
			calls = append(calls, e)
		}
		if e.Children {
			level++
		} else if e.Tag == dwarf.TagSubprogram {
			return calls
		}
	}
}

// contains reports whether a subprogram, inlined subroutine, or lexical block covers vaddr.
func (f *elfFile) contains(e *dwarf.Entry, vaddr uint64) bool {
	switch e.Tag {
	case dwarf.TagSubprogram, dwarf.TagInlinedSubroutine, dwarf.TagLexDwarfBlock:
	default:
		return false
	}
	ranges, err := f.dwarf.Ranges(e)
	if err != nil {
		return false
	}
	for _, rg := range ranges {
		if vaddr >= rg[0] && vaddr < rg[1] {
			return true
		}
	}
	return false
}

// originName returns the name of the function an inlined subroutine entry is an instance of.
func (f *elfFile) originName(e *dwarf.Entry) string {
	off, ok := e.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset)
	if !ok {
		return "?"
	}
	r := f.dwarf.Reader()
	r.Seek(off)
	origin, err := r.Next()
	if err != nil || origin == nil {
		return "?"
	}
	name, _ := origin.Val(dwarf.AttrName).(string)
	return name
}

// callSite returns the file and line an inlined subroutine entry was called from.
func callSite(e *dwarf.Entry, files []*dwarf.LineFile) (string, int) {
	line, _ := e.Val(dwarf.AttrCallLine).(int64)
	idx, ok := e.Val(dwarf.AttrCallFile).(int64)
	if !ok || idx < 0 || int(idx) >= len(files) || files[idx] == nil {
		return "", int(line)
	}
	return files[idx].Name, int(line)
}

// Symbolizer resolves kernel and user addresses, caching each process's mappings and each file's symbols.
type Symbolizer struct {
	Kernel *Kernel
	procs  map[int]*Process
	files  map[string]*elfFile
}

// New returns a Symbolizer for the running kernel.
func New() (*Symbolizer, error) {
	k, err := NewKernel()
	if err != nil {
		return nil, fmt.Errorf("read kernel symbols: %w", err)
	}
	return &Symbolizer{Kernel: k, procs: map[int]*Process{}, files: map[string]*elfFile{}}, nil
}

// User returns the function containing addr in process pid. It reads the process's mappings on its first sample, and
// again when they do not cover addr: a process sampled between fork and exec, or that has since mapped another file,
// has mappings that no longer describe it.
func (s *Symbolizer) User(pid int, addr uint64) (Symbol, bool) {
	p, ok := s.procs[pid]
	if !ok || p != nil && !p.covers(addr) {
		p, _ = NewProcess(pid, s.files)
		s.procs[pid] = p
	}
	if p == nil {
		return Symbol{}, false
	}
	return p.Symbolize(addr)
}
