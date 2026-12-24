# Toolchain Install

This page takes you from an empty directory to a command that prints a process ID each time a process calls
`execve`. You can build the command on Linux or macOS. Run it on Linux.

## Prerequisites

| Task | What You Need |
|------|---------------|
| Compile a Go package | Go, TinyGo, and the LLVM tools `llvm-link`, `opt`, and `llc` with BPF support |
| Generate and compile a Go loader from an existing object | Go and the tinybpf CLI |
| Run the probe | Linux with ring buffers (5.8+), the `syscalls/sys_enter_execve` tracepoint, and permission to load and attach BPF programs |

Check the [support matrix](support-matrix.md#toolchain) for exact versions. TinyGo bundles LLVM for its own use.
tinybpf also runs the LLVM command-line tools. Neither a copy of the target kernel's headers nor root access is
required to build.

## Install

If you already have the tools, skip to [CLI Only](#cli-only). For a manual installation use the upstream
[Go](https://go.dev/doc/install), [TinyGo](https://tinygo.org/getting-started/install/), and
[LLVM](https://releases.llvm.org/) packages for your platform.

### Automated

From a checkout, choose the command for your host.

```bash
git clone https://github.com/kyleseneker/tinybpf.git
cd tinybpf
```

| Host | Command | What Changes |
|------|---------|--------------|
| macOS | `make setup` | Uses Homebrew to install missing Go, TinyGo, LLVM, and QEMU packages. Check any existing versions with `make doctor`. |
| Debian or Ubuntu | `sudo make setup` | Adds the apt.llvm.org repository, installs LLVM and TinyGo, and tries to install bpftool. It can replace `/usr/local/go` to install the selected Go release. |

Review [the setup script](https://github.com/kyleseneker/tinybpf/blob/main/scripts/setup.sh) first on a shared
machine. Open a new shell if your `PATH` changed. Run `make doctor` in the checkout to check the tools, then create
your own project **outside the checkout** so it has its own Go module and workspace.

### Container

The [Dockerfile](https://github.com/kyleseneker/tinybpf/blob/main/Dockerfile) builds a Linux image with the
toolchain and the CLI from the checkout. To build without installing the tools on your host, run this from the clone.

```bash
docker build -t tinybpf .
docker run --rm tinybpf tinybpf doctor
```

From a project directory containing `go.mod`, `tinybpf.json`, and `bpf/`, mount the project at `/work`.

```bash
docker run --rm -v "$PWD:/work" tinybpf tinybpf build ./bpf
```

The container runs as root and writes the object into your project. This build needs no extra privileges.
For interactive development, the [dev container](https://github.com/kyleseneker/tinybpf/tree/main/.devcontainer)
runs privileged, mounts tracefs, and runs `tinybpf doctor`. Use it on a trusted development host. The underlying
Linux kernel and container policy determine which BPF features you can use.

### CLI Only

With the toolchain installed, create a new module. Adding tinybpf as a Go tool keeps the CLI and the `bpf`
package at the same version.

```bash
mkdir my_probe && cd my_probe
go mod init my_probe
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@v0.13.0
```

If you prefer a standalone CLI, `go install github.com/kyleseneker/tinybpf/cmd/tinybpf@v0.13.0` installs it into
`GOBIN` or `$(go env GOPATH)/bin`. You can also download a
[release archive](https://github.com/kyleseneker/tinybpf/releases) and check its provenance with
`gh attestation verify <archive> --repo kyleseneker/tinybpf`. The rest of this page uses the module tool.

### Verify

```bash
go tool tinybpf version
go tool tinybpf doctor
```

Check the reported paths and versions, including the TinyGo line. `doctor` can succeed with a warning if
TinyGo is missing because [link](cli-reference.md#link) can work with LLVM alone. For a package build, resolve
any warnings about TinyGo or an older LLVM first. See [setup issues](troubleshooting.md#setup-issues).

## Build Your First Probe

Continue in `my_probe`. `init` writes six files and refuses to overwrite existing files.

```bash
go tool tinybpf init my_probe
make generate
go mod tidy
go tool tinybpf verify build/my_probe.bpf.o
```

`make generate` runs both the BPF build and loader generation. With no Make installed, use `go generate .`
in its place. The last command should print `build/my_probe.bpf.o: valid BPF ELF object`. This checks the
file offline. The kernel checks the program when you run the command.

On Linux, build the command and start tracing.

```bash
go build -o my_probe .
sudo ./my_probe
```

When you see `tracing execs; press Ctrl+C to stop`, run `/bin/true` in a second terminal. Look for a line such
as `exec by pid 48213`. Other processes can produce events too. Press Ctrl+C to close the reader and detach.

### Cross-Compiling for Linux

For an amd64 Linux machine, run these commands from the same project on the build host. Substitute `arm64` in
both commands that name an architecture for an arm64 target.

```bash
go tool tinybpf build --arch amd64 ./bpf
go tool tinybpf generate --package main build/my_probe.bpf.o
GOOS=linux GOARCH=amd64 go build -o my_probe .
```

Keep the CLI running on the host. `--arch` selects the kernel's register layout and syscall constants.
`GOOS` and `GOARCH` on the last command select the userspace binary. The generated file embeds the object
and carries its architecture build tag. Copy just `my_probe` to the matching Linux host and run `sudo ./my_probe`.

## Choosing a Version

The quick start and [tutorial](tutorial.md) use `v0.13.0`. The site follows `main`, which can have
[unreleased changes](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md#unreleased). For the latest
published release, use `@latest`. To try the unreleased code in a module that already has a probe, run the following.

```bash
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@main
go tool tinybpf version
make generate
go mod tidy
```

Go records the resolved version in `go.mod`. Keep `go.mod` and `go.sum` with your project, review the
[changelog](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md) for API changes, and regenerate
loaders when upgrading. To pin a specific revision, replace `@main` with a tag or commit hash.

## Editor Setup

BPF files start with `//go:build tinygo`. Set the tag for gopls so it checks those files and offers completions.
For VS Code, add this to `settings.json`.

```json
{
  "gopls": {
    "build.buildFlags": ["-tags=tinygo"]
  }
}
```

Other editors can pass `GOFLAGS=-tags=tinygo` to gopls. Keep this setting local to the language server.
The standard Go compiler builds the userspace command and uses the stub file in `bpf/`.

Next, [count successful execs by name](tutorial.md) or [choose a complete example](https://github.com/kyleseneker/tinybpf#examples).
