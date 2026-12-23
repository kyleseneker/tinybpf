package transform

import (
	"go/token"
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
// under runtime/ or internal/, but not of the two that hold the plain Go of packages bytes and strings, or one of the C
// names of its start-up code, main, __dynamic_loader, and tinygo_*.
func isRuntimeSymbol(name string) bool {
	switch pkg, _ := symbolPackage(name); pkg {
	case "":
		return name == "main" || name == "__dynamic_loader" || strings.HasPrefix(name, "tinygo_")
	case "internal/bytealg", "internal/stringslite":
		return false
	default:
		return pkg == "runtime" || strings.HasPrefix(pkg, "runtime/") || strings.HasPrefix(pkg, "internal/")
	}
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

// isStringComparison reports whether name names a runtime function that compares strings: a loop over their bytes, which
// needs nothing else of the runtime.
func isStringComparison(name string) bool {
	return name == "runtime.stringEqual" || name == "runtime.stringLess"
}

// tinyGoDataKind returns the kind of the data TinyGo generates that the global named name is, named pkg$kind, such as
// string for the bytes of a string (main$string, main$string.1) or alloc for the elements of a slice (main$alloc), or
// "" if it is a Go variable. llc places such data as it does C's literals, such as a string with a NUL in a mergeable
// .rodata.str1.1.
func tinyGoDataKind(name string) string {
	pkg, data := symbolPackage(name)
	if !data {
		return ""
	}
	kind, _, _ := strings.Cut(name[len(pkg)+1:], ".")
	return kind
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

// goName returns the Go name of sym, the symbol of a package-level variable or function: count for main.count and for
// example.com/pkg.count, or sym if it is no Go symbol's.
func goName(sym string) string {
	pkg, _ := symbolPackage(sym)
	if pkg == "" {
		return sym
	}
	return sym[len(pkg)+1:]
}

// isCoreTypeName reports whether name, a Go type's name as TinyGo writes it in debug info, such as
// main.bpfCoreTaskStruct, names a CO-RE struct: bpfCore plus a kernel struct's name, with any flavor, such as ___old,
// in any package of the program.
func isCoreTypeName(name string) bool {
	return strings.HasPrefix(goName(name), "bpfCore")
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

// declKind is what tinybpf takes a function without a body to be.
type declKind int

// The kinds of functions without a body.
const (
	otherDecl     declKind = iota // one tinybpf does not know, which closed-world fails the build at a call to
	helperDecl                    // a BPF helper, which rewrite-helpers calls by its number
	kfuncDecl                     // a kfunc, which kfuncs names for the kernel function
	coreDecl                      // a CO-RE check or marker, which the core passes rewrite
	intrinsicDecl                 // an LLVM intrinsic, which llc lowers
	panicDecl                     // panicCallee, which the post-opt passes remove
)

// declOf returns what the function without a body named name is, and the Go name that names a helper, kfunc, or CO-RE
// check. A function named bpfKfunc plus a kfunc's name is the kfunc. In the bpf package, one named Core plus a check's
// name, such as CoreFieldExists, is the CO-RE check, an unexported one, such as coreTypeInfo, a CO-RE marker, and any
// other the helper bpf plus its name, such as bpfMapLookupElem for bpf.MapLookupElem. In any other package of the
// program, one named bpf plus a helper's name is the helper, and bpfCore plus anything one the core passes reject,
// since the CO-RE checks are the bpf package's.
func declOf(name string) (declKind, string) {
	switch {
	case isLLVMName(name):
		return intrinsicDecl, ""
	case name == panicCallee:
		return panicDecl, ""
	}
	pkg, data := symbolPackage(name)
	ident := goName(name)
	switch {
	case pkg == "" || data || isRuntimeSymbol(name) || !token.IsIdentifier(ident):
		return otherDecl, ""
	case strings.HasPrefix(ident, "bpfKfunc"):
		return kfuncDecl, ident
	case pkg == bpfPackage && strings.HasPrefix(ident, "Core"):
		return coreDecl, ident
	case pkg == bpfPackage && token.IsExported(ident):
		return helperDecl, "bpf" + ident
	case pkg == bpfPackage:
		return coreDecl, ident
	case strings.HasPrefix(ident, "bpfCore"):
		return coreDecl, ident
	case strings.HasPrefix(ident, "bpf"):
		return helperDecl, ident
	}
	return otherDecl, ""
}
