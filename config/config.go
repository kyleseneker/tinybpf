// Package config loads tinybpf project configuration from a tinybpf.json
// file and converts it to [github.com/kyleseneker/tinybpf.Request] values.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// Filename is the conventional config file name.
const Filename = "tinybpf.json"

// Config holds all user-provided project settings.
type Config struct {
	Build     Build     `json:"build"`
	Toolchain Toolchain `json:"toolchain"`
}

// Build holds build-related settings.
type Build struct {
	Output       string            `json:"output"`
	CPU          string            `json:"cpu"`
	Arch         string            `json:"arch"`
	OptProfile   string            `json:"opt_profile"`
	BTF          *bool             `json:"btf"`
	Cache        *bool             `json:"cache"`
	Timeout      string            `json:"timeout"`
	Programs     map[string]string `json:"programs"`
	CustomPasses []string          `json:"custom_passes"`
}

// Toolchain holds LLVM and TinyGo tool path overrides.
type Toolchain struct {
	LLVMDir     string `json:"llvm_dir"`
	LLVMLink    string `json:"llvm_link"`
	Opt         string `json:"opt"`
	LLC         string `json:"llc"`
	LLVMAr      string `json:"llvm_ar"`
	LLVMObjcopy string `json:"llvm_objcopy"`
	Pahole      string `json:"pahole"`
	TinyGo      string `json:"tinygo"`
}

// Load reads and validates a tinybpf.json config file at the given path. Its relative paths are taken from the
// file's directory, not the working directory, as the project's own paths are: build.output, toolchain.llvm_dir,
// and each tool path that has a slash. A tool given by name alone is still looked up on PATH.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %q: %w", path, err)
	}
	cfg, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("parsing config %q: %w", path, err)
	}
	if err := validate(cfg, path); err != nil {
		return nil, err
	}
	resolvePaths(cfg, filepath.Dir(path))
	return cfg, nil
}

// resolvePaths makes cfg's relative paths relative to dir.
func resolvePaths(cfg *Config, dir string) {
	under := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	tool := func(p string) string {
		if !strings.ContainsAny(p, "/"+string(filepath.Separator)) {
			return p
		}
		return under(p)
	}
	cfg.Build.Output = under(cfg.Build.Output)
	tc := &cfg.Toolchain
	tc.LLVMDir = under(tc.LLVMDir)
	for _, p := range []*string{&tc.LLVMLink, &tc.Opt, &tc.LLC, &tc.LLVMAr, &tc.LLVMObjcopy, &tc.Pahole, &tc.TinyGo} {
		*p = tool(*p)
	}
}

// parse decodes one JSON object of known keys, so that a misspelled key fails rather than being ignored.
func parse(data []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the top-level object")
	}
	return &cfg, nil
}

// Find walks parent directories from startDir looking for tinybpf.json.
func Find(startDir string) (string, error) {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(dir, Filename)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

// ParseTimeout parses the timeout string into a time.Duration.
func ParseTimeout(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid timeout %q: %w", s, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("timeout must be positive, got %s", d)
	}
	return d, nil
}

// validate checks that all config values are well-formed.
func validate(cfg *Config, path string) error {
	for i, p := range cfg.Build.CustomPasses {
		if err := llvm.ValidatePassFlag(p); err != nil {
			return fmt.Errorf("config %q: custom_passes[%d]: %w", path, i, err)
		}
	}
	if err := llvm.ValidateProfile(cfg.Build.OptProfile); err != nil {
		return fmt.Errorf("config %q: opt_profile: %w", path, err)
	}
	if cfg.Build.Timeout != "" {
		if _, err := ParseTimeout(cfg.Build.Timeout); err != nil {
			return fmt.Errorf("config %q: %w", path, err)
		}
	}
	return nil
}
