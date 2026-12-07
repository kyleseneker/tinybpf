# Toolchain Install

For the build flow (scaffold -> build -> generate -> load) see the
[README quickstart](../README.md#quick-start) and the [tutorial](tutorial.md).
This page covers toolchain installation only.

## Prerequisites

The canonical, version-tested prerequisites list (including platform
support) lives in [Support Matrix](support-matrix.md). At a minimum you need
Go 1.26+, the latest TinyGo (0.45), and LLVM (`llvm-link`, `opt`, `llc`);
`llvm-ar` / `llvm-objcopy` are required for archive and object inputs, and
`pahole` is required when building with `--btf` on objects without debug info.
System LLVM must be >= the major version bundled with TinyGo (TinyGo 0.45.x
bundles LLVM 22).

## Install

### Automated

```bash
git clone https://github.com/kyleseneker/tinybpf.git
cd tinybpf
make setup    # installs Go, TinyGo, LLVM, and tools: Homebrew on macOS; on Debian and Ubuntu, sudo make setup
make doctor   # verify everything is working
```

### Container

The repository's `Dockerfile` holds the whole toolchain, Go, TinyGo, LLVM, and bpftool, with tinybpf. Its
`.devcontainer` builds it for VS Code's Dev Containers and Codespaces: open the clone and reopen it in the container,
and `tinybpf doctor` runs when it is created. The container is privileged and mounts tracefs, so on a Linux kernel,
including Docker Desktop's, programs load and attach in it.

Without the editor:

```bash
git clone https://github.com/kyleseneker/tinybpf.git
docker build -t tinybpf tinybpf
cd my_probe
docker run --rm -v "$PWD:/work" tinybpf tinybpf build ./bpf
```

### CLI only

In a project, add tinybpf as a Go tool, as the [quick start](../README.md#quick-start) does. The CLI then has the
same version as the project's `bpf` package, and `go tool tinybpf` runs it:

```bash
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@latest
```

Or install it on your `PATH`:

```bash
go install github.com/kyleseneker/tinybpf/cmd/tinybpf@latest
```

Either way, `tinybpf version` reports the module version you installed. Release binaries are on the
[releases page](https://github.com/kyleseneker/tinybpf/releases), each with a build provenance attestation that
`gh attestation verify <archive> --repo kyleseneker/tinybpf` checks.

### Verify

```bash
go tool tinybpf doctor   # or tinybpf doctor, if it is on your PATH
```

`doctor` resolves each LLVM tool, prints its path and version, and warns if
anything is missing or too old, or if TinyGo refuses the Go on your `PATH`.
LLVM doesn't have to be on your `PATH`: Homebrew's keg-only `llvm` and
apt.llvm.org's `/usr/lib/llvm-22/bin` are found as they are installed.

## Editor setup

A BPF program's files start with `//go:build tinygo`, so gopls skips them unless the `tinygo` tag is set: it shows no errors and completes nothing in them. Set the tag for gopls; in VS Code's `settings.json`:

```json
{
  "gopls": {
    "build.buildFlags": ["-tags=tinygo"]
  }
}
```

Other editors take the same gopls setting, or run gopls with `GOFLAGS=-tags=tinygo` in its environment. Set it for gopls only, not for `go build`, which would then compile the BPF package with the standard Go compiler and fail on the `bpf` package's helper declarations.
