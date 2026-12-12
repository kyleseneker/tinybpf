package cli

import (
	"bytes"
	"context"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Run(context.Background(), args, &out, &errOut)
	return out.String(), errOut.String(), code
}

// requireOutput fails t unless out holds each of want.
func requireOutput(t *testing.T, name, out string, want []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("%s missing %q, got:\n%s", name, w, out)
		}
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout []string
		wantStderr []string
	}{
		{name: "no command", wantCode: 2,
			wantStderr: []string{"error: a command is required\n\n", "Usage: tinybpf <command> [flags] [arguments]"}},
		{name: "help", args: []string{"help"},
			wantStdout: []string{"Usage: tinybpf <command>", "  build        Compile a Go package", "  clean-cache "}},
		{name: "--help", args: []string{"--help"}, wantStdout: []string{"Usage: tinybpf <command>"}},
		{name: "-h", args: []string{"-h"}, wantStdout: []string{"Usage: tinybpf <command>"}},
		{name: "--version", args: []string{"--version"}, wantStdout: []string{"tinybpf "}},
		{name: "a command", args: []string{"version"}, wantStdout: []string{"tinybpf "}},
		{name: "unknown command", args: []string{"notacommand"}, wantCode: 2,
			wantStderr: []string{`error: unknown command "notacommand"`, "Usage: tinybpf <command>"}},
		{name: "a flag in place of a command", args: []string{"--input", "/dev/null"}, wantCode: 2,
			wantStderr: []string{`error: unknown command "--input"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := runCLI(t, tt.args...)
			if code != tt.wantCode {
				t.Fatalf("Run(%q) = %d, want %d; stderr:\n%s", tt.args, code, tt.wantCode, stderr)
			}
			requireOutput(t, "stdout", stdout, tt.wantStdout)
			requireOutput(t, "stderr", stderr, tt.wantStderr)
		})
	}
}

func TestCommandRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout []string
		wantStderr []string
	}{
		{name: "help, to stdout", args: []string{"build", "--help"},
			wantStdout: []string{"Usage: tinybpf build [flags] <package>\n\nCompile a Go package", "-tinygo"}},
		{name: "-h", args: []string{"init", "-h"}, wantStdout: []string{"Usage: tinybpf init <name>\n"}},
		{name: "a flag it doesn't have", args: []string{"doctor", "--unknown-flag"}, wantCode: 2,
			wantStderr: []string{"error: flag provided but not defined: -unknown-flag\n\n", "Usage: tinybpf doctor [flags]"}},
		{name: "a missing argument", args: []string{"init"}, wantCode: 2,
			wantStderr: []string{"error: tinybpf init takes <name> after its flags\n\n", "Usage: tinybpf init <name>"}},
		{name: "an argument too many", args: []string{"verify", "a.o", "b.o"}, wantCode: 2,
			wantStderr: []string{"error: tinybpf verify takes <object> after its flags"}},
		{name: "an argument for a command that takes none", args: []string{"doctor", "x", "y"}, wantCode: 2,
			wantStderr: []string{"error: tinybpf doctor takes no arguments, not x y"}},
		{name: "a flag after the arguments, which is an argument", args: []string{"generate", "a.o", "--ident", "P"},
			wantCode: 2, wantStderr: []string{"error: tinybpf generate takes <object> after its flags"}},
		{name: "a flag link does not have, as it runs no TinyGo", args: []string{"link", "--tinygo", "tinygo"},
			wantCode: 2, wantStderr: []string{"error: flag provided but not defined: -tinygo"}},
		{name: "version's flag it doesn't have", args: []string{"version", "--bogus"}, wantCode: 2,
			wantStderr: []string{"error: flag provided but not defined: -bogus"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := runCLI(t, tt.args...)
			if code != tt.wantCode {
				t.Fatalf("Run(%q) = %d, want %d; stderr:\n%s", tt.args, code, tt.wantCode, stderr)
			}
			requireOutput(t, "stdout", stdout, tt.wantStdout)
			requireOutput(t, "stderr", stderr, tt.wantStderr)
		})
	}
	// clean-cache --help prints its help and cleans nothing.
	cacheHome := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	entry := filepath.Join(cacheHome, "tinybpf", "v1", "entry")
	if err := os.MkdirAll(filepath.Dir(entry), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if stdout, _, code := runCLI(t, "clean-cache", "--help"); code != 0 || !strings.Contains(stdout, "Usage: tinybpf clean-cache\n") {
		t.Fatalf("clean-cache --help = %d, %q; want its help", code, stdout)
	}
	if _, err := os.Stat(entry); err != nil {
		t.Fatalf("clean-cache --help cleaned the cache: %v", err)
	}
}

func TestCommandArgsText(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"package"}, "<package>"},
		{[]string{"object", "output"}, "<object> <output>"},
	}
	for _, tt := range tests {
		if got := (command{args: tt.args}).argsText(); got != tt.want {
			t.Errorf("argsText of %q = %q, want %q", tt.args, got, tt.want)
		}
	}
}

// testCall returns a call of a command test that takes args, with the flags flags registers.
func testCall(args []string, flags func(fs *flag.FlagSet)) (*call, *bytes.Buffer) {
	var stderr bytes.Buffer
	fs := flag.NewFlagSet("tinybpf test", flag.ContinueOnError)
	flags(fs)
	return &call{cmd: command{name: "test", args: args, about: "Test command."}, fs: fs, stderr: &stderr}, &stderr
}

func TestCallUsage(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		flags func(fs *flag.FlagSet)
		want  string
	}{
		{name: "no flags", args: []string{"x"}, flags: func(*flag.FlagSet) {},
			want: "Usage: tinybpf test <x>\n\nTest command.\n"},
		{name: "flags, each with its default if it has one", flags: func(fs *flag.FlagSet) {
			fs.String("name", "", "A string flag.")
			fs.Duration("timeout", 0, "A duration flag whose default is another setting's.")
			fs.Duration("wait", 10*time.Second, "A duration flag with a default.")
		}, want: "Usage: tinybpf test [flags]\n\nTest command.\n\nFlags:\n  -name\n    \tA string flag.\n" +
			"  -timeout\n    \tA duration flag whose default is another setting's.\n" +
			"  -wait (default 10s)\n    \tA duration flag with a default.\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := testCall(tt.args, tt.flags)
			var out bytes.Buffer
			c.usage(&out)
			if out.String() != tt.want {
				t.Errorf("usage =\n%s\nwant:\n%s", out.String(), tt.want)
			}
		})
	}
}

func TestCallUsageErrorf(t *testing.T) {
	c, stderr := testCall(nil, func(*flag.FlagSet) {})
	if code := c.usageErrorf("something %s", "bad"); code != 2 {
		t.Errorf("usageErrorf = %d, want 2", code)
	}
	if want := "error: something bad\n\nUsage: tinybpf test\n\nTest command.\n"; stderr.String() != want {
		t.Errorf("stderr = %q, want %q", stderr.String(), want)
	}
}

func TestCallErrorf(t *testing.T) {
	c, stderr := testCall(nil, func(*flag.FlagSet) {})
	if code := c.errorf("something %s", "bad"); code != 1 {
		t.Errorf("errorf = %d, want 1", code)
	}
	if want := "error: something bad\n"; stderr.String() != want {
		t.Errorf("stderr = %q, want %q", stderr.String(), want)
	}
}

func TestUsageError(t *testing.T) {
	var out bytes.Buffer
	code := usageError(&out, func(w io.Writer) { io.WriteString(w, "Usage: x\n") }, "a %s", "problem")
	if want := "error: a problem\n\nUsage: x\n"; code != 2 || out.String() != want {
		t.Errorf("usageError = %d, %q; want 2, %q", code, out.String(), want)
	}
}

func TestPrintUsage(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out)
	want := []string{"Usage: tinybpf <command> [flags] [arguments]", "  help         Show this message.",
		"Run 'tinybpf <command> --help'"}
	for _, c := range commands {
		want = append(want, "  "+c.name+strings.Repeat(" ", 13-len(c.name))+c.about)
	}
	requireOutput(t, "usage", out.String(), want)
}
