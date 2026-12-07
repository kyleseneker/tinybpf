package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// ToRequest converts a Config into a [tinybpf.Request], applying defaults
// for any unset fields.
func ToRequest(cfg *Config) tinybpf.Request {
	req := tinybpf.Request{
		Output:       cfg.Build.Output,
		CPU:          cfg.Build.CPU,
		Arch:         cfg.Build.Arch,
		OptProfile:   cfg.Build.OptProfile,
		CustomPasses: cfg.Build.CustomPasses,
		Toolchain:    ResolveToolchain(cfg.Toolchain),
	}

	if cfg.Build.BTF != nil {
		req.EnableBTF = *cfg.Build.BTF
	}

	if cfg.Build.Cache != nil {
		req.Cache = *cfg.Build.Cache
	}

	if cfg.Build.Timeout != "" {
		d, _ := ParseTimeout(cfg.Build.Timeout)
		req.Timeout = d
	}

	if len(cfg.Build.Programs) > 0 {
		// Sorted, as a map's order changes from run to run and would change the build's cache keys.
		programs := slices.Sorted(maps.Keys(cfg.Build.Programs))
		sections := make(map[string]string, len(cfg.Build.Programs))
		for name, section := range cfg.Build.Programs {
			if section != "" {
				sections[name] = section
			}
		}
		req.Programs = programs
		if len(sections) > 0 {
			req.Sections = sections
		}
	}

	return req
}

// ResolveToolchain builds a [tinybpf.Toolchain] from the config Toolchain, applying llvm_dir as a prefix for any LLVM
// tool not explicitly set. llvm-ar and llvm-objcopy, which only some inputs need, are llvm_dir's only if it has them,
// and otherwise PATH's, so that an llvm_dir without them fails only a build that needs them. pahole is not an LLVM
// tool, so llvm_dir does not apply to it.
func ResolveToolchain(tc Toolchain) tinybpf.Toolchain {
	resolve := func(explicit, name string) string {
		if explicit != "" {
			return explicit
		}
		if tc.LLVMDir != "" {
			return filepath.Join(tc.LLVMDir, name)
		}
		return ""
	}
	optional := func(explicit, name string) string {
		path := resolve(explicit, name)
		if explicit == "" && path != "" {
			if _, err := os.Stat(path); err != nil {
				return ""
			}
		}
		return path
	}
	return tinybpf.Toolchain{
		ToolOverrides: llvm.ToolOverrides{
			LLVMLink: resolve(tc.LLVMLink, "llvm-link"),
			Opt:      resolve(tc.Opt, "opt"),
			LLC:      resolve(tc.LLC, "llc"),
			LLVMAr:   optional(tc.LLVMAr, "llvm-ar"),
			Objcopy:  optional(tc.LLVMObjcopy, "llvm-objcopy"),
			Pahole:   tc.Pahole,
		},
		TinyGo: tc.TinyGo,
	}
}
