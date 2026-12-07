package transform

import (
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// sourcePathsModule makes the module's source file names machine-independent, as go build -trimpath does: each
// DIFile's directory becomes the directory's import path, so the object's BTF names a program's source file as
// github.com/x/y/bpf/prog.go and not as a path on the machine that built it. llc puts the text of each line a
// program's instructions come from into the object's BTF, reading it from the file, which an import path doesn't
// locate, so the files of the module's line information get their source embedded in the DIFile, from which llc reads
// it instead.
func sourcePathsModule(m *ir.Module) {
	metaByID := metadataByID(m)
	embed := lineInfoFiles(m, metaByID)
	importDirs := make(map[string]string)
	for _, mn := range m.MetadataNodes {
		if mn.Kind != "DIFile" {
			continue
		}
		name, dir := unescapeLLVMString(mn.Fields["filename"]), unescapeLLVMString(mn.Fields["directory"])
		file := name
		if !filepath.IsAbs(name) && dir != "" {
			file = filepath.Join(dir, name)
		}
		if embed[mn.ID] && mn.Fields["source"] == "" {
			if data, err := os.ReadFile(filepath.Clean(file)); err == nil { //nolint:gosec // the build's own source file, which its line information names
				mn.SetString("source", escapeLLVMString(string(data)))
			}
		}
		if !filepath.IsAbs(file) {
			continue
		}
		absDir := filepath.Dir(file)
		trimmed, ok := importDirs[absDir]
		if !ok {
			trimmed = importDir(absDir)
			importDirs[absDir] = trimmed
		}
		mn.SetString("filename", escapeLLVMString(filepath.Base(file)))
		mn.SetString("directory", escapeLLVMString(trimmed))
	}
}

// lineInfoFiles returns the IDs of the DIFiles the line information of the module's functions names: the files of
// their DISubprograms and of the scopes of their instructions' DILocations, with the locations those were inlined at.
func lineInfoFiles(m *ir.Module, metaByID map[int]*ir.MetadataNode) map[int]bool {
	files := make(map[int]bool)
	seen := make(map[int]bool)
	var visit func(id int)
	visit = func(id int) {
		node := metaByID[id]
		if node == nil || seen[id] {
			return
		}
		seen[id] = true
		switch node.Kind {
		case "DILocation":
			visit(parseMetaID(node.Fields["scope"]))
			visit(parseMetaID(node.Fields["inlinedAt"]))
		case "DISubprogram", "DILexicalBlock", "DILexicalBlockFile":
			if f := parseMetaID(node.Fields["file"]); f >= 0 {
				files[f] = true
			}
			if node.Kind != "DISubprogram" {
				visit(parseMetaID(node.Fields["scope"]))
			}
		}
	}
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		for _, a := range fn.Metadata {
			if a.Key == "dbg" {
				visit(parseMetaID(a.Value))
			}
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				for _, a := range inst.Metadata {
					if a.Key == "dbg" {
						visit(parseMetaID(a.Value))
					}
				}
			}
		}
	}
	return files
}

// importDir returns the import path of dir, an absolute directory, as go build -trimpath names it: the path of the
// module whose go.mod is in dir or the nearest directory above it, with the module's version when that directory is
// in the module cache, such as github.com/x/y@v1.2.3, and none for the standard library's module, std; or, outside a
// module, dir's path below the nearest directory named src, the import path in a GOPATH or TinyGo's root; or, if
// neither, its name.
func importDir(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		if mod := goModPath(filepath.Join(d, "go.mod")); mod != "" {
			if base := filepath.Base(d); strings.Contains(base, "@") {
				mod += base[strings.LastIndex(base, "@"):]
			}
			if mod == "std" {
				mod = ""
			}
			return path.Join(mod, relSlash(d, dir))
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	for d := dir; filepath.Dir(d) != d; d = filepath.Dir(d) {
		if filepath.Base(d) == "src" {
			return relSlash(d, dir)
		}
	}
	return filepath.Base(dir)
}

// relSlash returns dir's path below base, with slashes, or "" for base itself.
func relSlash(base, dir string) string {
	rel, err := filepath.Rel(base, dir)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

// goModPath returns the module path the go.mod file at file declares, or "" if there is no such file or it declares
// none.
func goModPath(file string) string {
	data, err := os.ReadFile(filepath.Clean(file)) //nolint:gosec // the go.mod beside one of the build's source files
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module")
		if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t' && rest[0] != '"' && rest[0] != '`') {
			continue
		}
		rest, _, _ = strings.Cut(rest, "//")
		rest = strings.TrimSpace(rest)
		if unquoted, err := strconv.Unquote(rest); err == nil {
			rest = unquoted
		}
		return rest
	}
	return ""
}

// escapeLLVMString returns s as LLVM writes it between the quotes of a string in IR: a printable ASCII character
// other than a backslash or a quote as itself, and any other byte as a backslash and two hex digits.
func escapeLLVMString(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 0x20 && c <= 0x7e && c != '\\' && c != '"' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('\\')
		b.WriteByte("0123456789ABCDEF"[c>>4])
		b.WriteByte("0123456789ABCDEF"[c&0xf])
	}
	return b.String()
}

// unescapeLLVMString returns the string an LLVM IR string's text between its quotes, s, holds: a backslash and two
// hex digits are the byte they spell, and two backslashes one backslash.
func unescapeLLVMString(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '\\' {
			b.WriteByte('\\')
			i++
			continue
		}
		if s[i] == '\\' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
