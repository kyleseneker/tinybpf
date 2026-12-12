package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// symbolPackage returns the import path of the Go package of the symbol TinyGo named name, and whether the symbol is
// data TinyGo generates for the package rather than a Go function or variable. TinyGo names a function or variable
// pkg.ident, a method (*pkg.T).m or (pkg.T).m, an instance of a generic one pkg.f[...], a type's descriptor
// reflect/types.type:..., and its data pkg$kind, such as main$string for a string's bytes. It returns "" for a name of
// no Go symbol: an LLVM intrinsic or global, a C name such as a program's or tinygo_signal_handler, or an interface
// method's dispatcher, interface:{...}.m$invoke.
func symbolPackage(name string) (pkg string, data bool) {
	if isLLVMName(name) {
		return "", false
	}
	s := strings.TrimLeft(name, "(*")
	if i := strings.IndexAny(s, "[:"); i >= 0 {
		s = s[:i]
	}
	start := strings.LastIndexByte(s, '/') + 1
	i := strings.IndexAny(s[start:], ".$")
	if i < 0 {
		return "", false
	}
	return s[:start+i], s[start+i] == '$'
}

// isLLVMName reports whether name is an LLVM intrinsic's or one of LLVM's globals, such as llvm.memset.p0.i64 or
// llvm.used.
func isLLVMName(name string) bool {
	return strings.HasPrefix(name, "llvm.")
}

// isRuntimeSymbol reports whether the symbol named name is TinyGo's runtime's: one of package runtime, or of a package
// under runtime/ or internal/, or one of the C names of its start-up code, main, __dynamic_loader, and tinygo_*.
func isRuntimeSymbol(name string) bool {
	pkg, _ := symbolPackage(name)
	if pkg == "" {
		return name == "main" || name == "__dynamic_loader" || strings.HasPrefix(name, "tinygo_")
	}
	return pkg == "runtime" || strings.HasPrefix(pkg, "runtime/") || strings.HasPrefix(pkg, "internal/")
}

// isRuntimeFuncInModule reports whether fn, a function of m, is TinyGo's runtime's, by its symbol's name or, for one
// the runtime exports under a C name, such as fminimum, its DISubprogram's.
func isRuntimeFuncInModule(m *ir.Module, fn *ir.Function) bool {
	if isRuntimeSymbol(fn.Name) {
		return true
	}
	sp := subprogram(m, fn)
	return sp != nil && isRuntimeSymbol(sp.Fields["name"])
}

// isTinyGoData reports whether the global named name is data TinyGo generates, named pkg$kind, such as the bytes of a
// string (main$string) or the elements of a slice (main$alloc), rather than a Go variable. llc places it as it does
// C's literals, such as a string with a NUL in a mergeable .rodata.str1.1.
func isTinyGoData(name string) bool {
	_, data := symbolPackage(name)
	return data
}

// isMainVariable reports whether the global named name is a variable of package main, which a loader can set.
func isMainVariable(name string) bool {
	pkg, data := symbolPackage(name)
	return pkg == "main" && !data
}

// isUserFunc reports whether the function named name is the program's own code: a program, or a function or method
// of package main.
func isUserFunc(name string) bool {
	pkg, _ := symbolPackage(name)
	return pkg == "main" || !strings.ContainsAny(name, "./")
}

// isGeneratedFunc reports whether the function named name is one that TinyGo writes for the program's own code, such
// as the dispatcher of an interface's method.
func isGeneratedFunc(name string) bool {
	return strings.HasPrefix(name, "interface:") || strings.Contains(name, "$invoke") ||
		strings.Contains(name, "$thunk") || strings.Contains(name, "$bound")
}

// goVarName returns the Go name of the package variable whose symbol is sym: "count" for main.count, and "pkg.count"
// for example.com/pkg.count.
func goVarName(sym string) string {
	pkg, _ := symbolPackage(sym)
	if pkg == "main" {
		return sym[len("main."):]
	}
	return sym[strings.LastIndexByte(pkg, '/')+1:]
}
