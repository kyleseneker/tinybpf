package tinybpf_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kyleseneker/tinybpf"
)

func ExampleBuild() {
	result, err := tinybpf.Build(context.Background(), tinybpf.Config{
		Package: "./bpf",
		Output:  "probe.bpf.o",
	})
	if err != nil {
		fmt.Println("build failed:", err)
		return
	}
	fmt.Println("wrote", result.Output)
}

func ExampleBuild_inputs() {
	result, err := tinybpf.Build(context.Background(), tinybpf.Config{
		Inputs: []string{"module_a.ll", "module_b.ll"},
		Output: "combined.bpf.o",
	})
	if err != nil {
		fmt.Println("build failed:", err)
		return
	}
	fmt.Println("wrote", result.Output)
}

func ExampleLoadConfig() {
	dir, err := os.MkdirTemp("", "example")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, tinybpf.ConfigFile)
	data := `{"build": {"output": "build/probe.bpf.o", "programs": {"handler": "kprobe/do_sys_openat2"}}}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		return
	}

	cfg, err := tinybpf.LoadConfig(path)
	if err != nil {
		fmt.Println("load failed:", err)
		return
	}
	// The output, a relative path, is in the config file's directory.
	output, _ := filepath.Rel(dir, cfg.Output)
	fmt.Println("output:", output)
	fmt.Println("programs:", cfg.Programs)
	// Output:
	// output: build/probe.bpf.o
	// programs: map[handler:kprobe/do_sys_openat2]
}

func ExampleConfig_Override() {
	project := tinybpf.Config{Output: "build/probe.bpf.o", CPU: "v3"}
	project.Override(tinybpf.Config{CPU: "v4", Verbose: true})
	fmt.Println(project.Output, project.CPU, project.Verbose)
	// Output: build/probe.bpf.o v4 true
}
