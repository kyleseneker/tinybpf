package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/kyleseneker/tinybpf/elfcheck"
)

// runVerify validates a BPF ELF object offline.
func runVerify(_ context.Context, args []string, stdout, stderr io.Writer) int {
	var input string

	fs := newFlagSet(stderr, "tinybpf verify --input <file>", "Validate a BPF ELF object offline.")
	fs.StringVar(&input, "input", "", "Path to the BPF ELF object to validate.")
	fs.StringVar(&input, "i", "", "Path to the BPF ELF object to validate (shorthand).")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if input == "" {
		return usageErrorf(fs, stderr, "--input is required")
	}

	if err := elfcheck.Validate(input); err != nil {
		return cliErrorf(stderr, "%v", err)
	}

	fmt.Fprintf(stdout, "%s: valid BPF ELF object\n", input)
	return 0
}
