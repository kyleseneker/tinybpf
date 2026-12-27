package tinybpf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// ConfigFile is the name of a project's config file.
const ConfigFile = "tinybpf.json"

// LoadConfig reads the Config of a tinybpf.json. Its relative paths are taken from the file's directory, not the
// working directory, as the project's own paths are: Output, Toolchain.LLVMDir, and each tool path that has a slash.
// A tool given by name alone is still looked up on PATH.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("reading config %q: %w", path, err)
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("parsing config %q: %w", path, err)
	}
	c.resolvePaths(filepath.Dir(path))
	return c, nil
}

// resolvePaths makes c's relative paths relative to dir.
func (c *Config) resolvePaths(dir string) {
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
		if p = under(p); filepath.Base(p) == p {
			return "." + string(filepath.Separator) + p // Join drops the "./" that makes a name a path
		}
		return p
	}
	c.Output = under(c.Output)
	tc := &c.Toolchain
	tc.LLVMDir = under(tc.LLVMDir)
	for _, p := range []*string{&tc.LLVMLink, &tc.Opt, &tc.LLC, &tc.LLVMAr, &tc.TinyGo} {
		*p = tool(*p)
	}
}

// FindConfig returns the path of the tinybpf.json in dir or the nearest directory above it, up to the root of dir's
// module, or "" if there is none. In no module it looks only in dir, since the directories above may be others'.
func FindConfig(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	root := moduleRoot(dir)
	for {
		candidate := filepath.Join(dir, ConfigFile)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
		if dir == root {
			return "", nil
		}
		dir = filepath.Dir(dir)
	}
}

// moduleRoot returns the root of the module the absolute path dir is in, or dir if it is in none. As the go command
// does, it takes a go.mod in the system's temporary directory, where anyone can put one, for no module.
func moduleRoot(dir string) string {
	for root := dir; ; root = filepath.Dir(root) {
		if fi, err := os.Stat(filepath.Join(root, "go.mod")); err == nil && !fi.IsDir() {
			at, atErr := os.Stat(root)
			temp, tempErr := os.Stat(os.TempDir())
			if atErr == nil && tempErr == nil && os.SameFile(at, temp) {
				return dir
			}
			return root
		}
		if root == filepath.Dir(root) {
			return dir
		}
	}
}

// Override sets each of c's fields that o sets, each field of o, and of o.Toolchain, that is not its zero value. A
// slice or map replaces c's whole.
func (c *Config) Override(o Config) {
	override(reflect.ValueOf(c).Elem(), reflect.ValueOf(o))
}

// override sets each field of the struct dst that src, a struct of its type, sets, and each such field of its
// struct fields.
func override(dst, src reflect.Value) {
	for i := range src.NumField() {
		switch f := src.Field(i); {
		case f.Kind() == reflect.Struct:
			override(dst.Field(i), f)
		case !f.IsZero():
			dst.Field(i).Set(f)
		}
	}
}

// configFields is a Config without its JSON methods, which encoding/json encodes by its fields' tags.
type configFields Config

// configJSON is tinybpf.json's layout of a Config.
type configJSON struct {
	Build     buildJSON  `json:"build"`
	Toolchain *Toolchain `json:"toolchain,omitempty"`
}

// buildJSON is tinybpf.json's build object: the Config's settings, with its timeout as text.
type buildJSON struct {
	*configFields
	Timeout string `json:"timeout,omitempty"`
}

// MarshalJSON returns c as tinybpf.json holds it.
func (c Config) MarshalJSON() ([]byte, error) {
	j := configJSON{Build: buildJSON{configFields: (*configFields)(&c)}}
	if c.Timeout != 0 {
		j.Build.Timeout = c.Timeout.String()
	}
	if c.Toolchain != (Toolchain{}) {
		j.Toolchain = &c.Toolchain
	}
	return json.Marshal(j)
}

// UnmarshalJSON reads c from tinybpf.json's layout. A key it does not know fails, so that a misspelled one is not
// ignored.
func (c *Config) UnmarshalJSON(data []byte) error {
	j := configJSON{Build: buildJSON{configFields: (*configFields)(c)}, Toolchain: &c.Toolchain}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return err
	}
	if j.Build.Timeout != "" {
		d, err := time.ParseDuration(j.Build.Timeout)
		if err != nil {
			return fmt.Errorf("timeout: %w", err)
		}
		c.Timeout = d
	}
	return nil
}
