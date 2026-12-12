// Package cli implements the tinybpf command-line interface.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// command is one of tinybpf's commands.
type command struct {
	name  string
	args  []string                      // the arguments it takes after its flags, by what each is, as "package"
	about string                        // what it does
	flags func(fs *flag.FlagSet) action // registers its flags, and returns what it does with them
}

// action does what a command does, once its flags are parsed, and returns the exit code.
type action func(ctx context.Context, c *call) int

// call is a run of a command: the command, its flags, the arguments after them, and where it writes.
type call struct {
	cmd    command
	fs     *flag.FlagSet
	args   []string
	stdout io.Writer
	stderr io.Writer
}

// commands are tinybpf's commands, in the order help lists them.
var commands = []command{
	{"build", []string{"package"}, "Compile a Go package to a BPF ELF object.", buildCommand},
	{"link", nil, "Link LLVM IR into a BPF ELF object.", linkCommand},
	{"init", []string{"name"}, "Scaffold a new BPF project in the current directory.", initCommand},
	{"verify", []string{"object"}, "Validate a BPF ELF object offline.", verifyCommand},
	{"generate", []string{"object"}, "Generate a Go loader from a BPF ELF object.", generateCommand},
	{"doctor", nil, "Check the toolchain installation.", doctorCommand},
	{"clean-cache", nil, "Remove cached build artifacts.", cleanCacheCommand},
	{"version", nil, "Print version information.", versionCommand},
}

// Run runs the command args names with the rest of args, and returns its exit code: 0 on success, 1 when the command
// fails, and 2 when it is used wrong.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr, printUsage, "a command is required")
	}
	name := args[0]
	switch name {
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "--version", "-version":
		name = "version"
	}
	i := slices.IndexFunc(commands, func(c command) bool { return c.name == name })
	if i < 0 {
		return usageError(stderr, printUsage, "unknown command %q", args[0])
	}
	return commands[i].run(ctx, args[1:], stdout, stderr)
}

// run runs cmd with args, its flags and arguments: its help, to stdout, with -h or --help, and a usage error for a flag
// it doesn't have or arguments it doesn't take.
func (cmd command) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tinybpf "+cmd.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	act := cmd.flags(fs)
	c := &call{cmd: cmd, fs: fs, stdout: stdout, stderr: stderr}
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		c.usage(stdout)
		return 0
	case err != nil:
		return c.usageErrorf("%v", err)
	}
	c.args = fs.Args()
	if len(c.args) != len(cmd.args) {
		if len(cmd.args) == 0 {
			return c.usageErrorf("tinybpf %s takes no arguments, not %s", cmd.name, strings.Join(c.args, " "))
		}
		return c.usageErrorf("tinybpf %s takes %s after its flags", cmd.name, cmd.argsText())
	}
	return act(ctx, c)
}

// argsText returns cmd's arguments as its usage gives them, as "<package>".
func (cmd command) argsText() string {
	var b strings.Builder
	for i, a := range cmd.args {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("<" + a + ">")
	}
	return b.String()
}

// usage writes c's command's usage to w: how to run it, what it does, and its flags, each with its default, if any.
func (c *call) usage(w io.Writer) {
	var flags []*flag.Flag
	c.fs.VisitAll(func(f *flag.Flag) { flags = append(flags, f) })
	line := "tinybpf " + c.cmd.name
	if len(flags) > 0 {
		line += " [flags]"
	}
	if len(c.cmd.args) > 0 {
		line += " " + c.cmd.argsText()
	}
	fmt.Fprintf(w, "Usage: %s\n\n%s\n", line, c.cmd.about)
	if len(flags) == 0 {
		return
	}
	fmt.Fprintln(w, "\nFlags:")
	for _, f := range flags {
		fmt.Fprintf(w, "  -%s", f.Name)
		if !slices.Contains([]string{"", "false", "0", "0s"}, f.DefValue) {
			fmt.Fprintf(w, " (default %s)", f.DefValue)
		}
		fmt.Fprintf(w, "\n    \t%s\n", f.Usage)
	}
}

// usageErrorf reports that c's command was used wrong, with its usage, and returns exit code 2.
func (c *call) usageErrorf(format string, args ...any) int {
	return usageError(c.stderr, c.usage, format, args...)
}

// errorf reports that c's command failed, and returns exit code 1.
func (c *call) errorf(format string, args ...any) int {
	fmt.Fprintf(c.stderr, "error: "+format+"\n", args...)
	return 1
}

// usageError writes to w the error that format gives, then the command's usage, and returns exit code 2, the code of
// a command used wrong.
func usageError(w io.Writer, usage func(io.Writer), format string, args ...any) int {
	fmt.Fprintf(w, "error: "+format+"\n\n", args...)
	usage(w)
	return 2
}

// printUsage writes tinybpf's usage to w: its commands and what each does.
func printUsage(w io.Writer) {
	fmt.Fprintf(w, "tinybpf %s — Write eBPF programs in Go\n\nUsage: tinybpf <command> [flags] [arguments]\n\nCommands:\n",
		version())
	for _, c := range commands {
		fmt.Fprintf(w, "  %-12s %s\n", c.name, c.about)
	}
	fmt.Fprintf(w, "  %-12s %s\n\nRun 'tinybpf <command> --help' for a command's flags and arguments.\n", "help",
		"Show this message.")
}
