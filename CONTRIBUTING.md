# Contributing / Development

Notes for hacking on `tinybpf` itself. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Conventions

The contributor-facing project rules:

- Run `make lint` before every `git push`.
- Use one-line conventional commits (`type(scope): subject`); no body
  paragraphs and no `Co-Authored-By` trailer.
- A transform stage is declared in `internal/transform/stages.go` and is the
  file `pass_<name>.go`, with a row in the stage tables of
  [docs/architecture.md](docs/architecture.md), which a test checks. A stage
  that checks each item on its own is **collect-all**, returning every
  problem at once; one whose failure leaves a partly rewritten module is
  **fail-fast**.
- Errors say what is wrong in terms of the Go program, with its Go line
  where there is one; a hint says what to do, not what failed (put that in
  the error: `fmt.Errorf("creating the output directory: %w", err)`). An
  error only a tinybpf bug can cause gets the hint that says so. Progress
  messages print only with `--verbose`; warnings start with `warning:`.
- Transforms must **fail loud on partial match**. If a pass recognizes *what*
  a construct is but cannot parse *how*, return an error -- do not silently
  skip it.
- The helper table in `internal/transform/bpfhelpers_gen.go`, and the bpf
  package's `helpers.go` and `maptypes.go`, are generated from the kernel's
  `bpf.h` by `internal/transform/gen.go`, and each example's loader by
  `tinybpf generate`; don't edit them by hand. `make generate` regenerates
  them all, and CI fails if they differ from what it writes. The kernel no
  longer adds helpers (new interfaces are kfuncs), so the helper tables change
  only for a new map type or flag, from a newer kernel's `bpf.h`.

## Setup

```bash
make setup     # installs the toolchain, with QEMU on macOS and bpftool on Linux
make doctor    # verify the toolchain
```

`toolchain.env` gives the versions of the toolchain and of golangci-lint, which `make lint` runs. A new version goes
there alone: setup, the Dockerfile, CI, and the Makefile read it, and CI checks the support matrix and `tinybpf doctor`
against it.

macOS installs via Homebrew. Linux installs via apt (requires `sudo`).

## Running tests

```bash
make test           # unit tests
make test-examples  # build every example twice per arch, check it against its manifest, and build it verifier-safe
make test-kernel    # run testdata/kernel's programs in this kernel (Linux, requires root)
make check          # lint + tests
make cover          # tests with coverage
make bench          # transform benchmarks
make fixtures       # regenerate the TinyGo IR fixtures in testdata, in a pinned TinyGo image (docker or podman); CI fails on a diff
```

The tests need LLVM, which `make setup` installs. They find it as a build does, on `PATH` or where a package manager
puts it, and fail without it. `make test` builds the kitchen sink, TinyGo output that uses every feature of the `bpf`
package, and fails if its object differs from `testdata/kitchensink.manifest`: its programs with the helpers, kfuncs,
and maps they use and their CO-RE relocations, its maps with their types, sizes, flags, pinning, inner maps, and
contents, and its variables. `make test-examples` also needs TinyGo. It builds each example for amd64 and arm64, twice
each without the cache, and fails if two builds differ by a byte or an object differs from the example's manifest in
`testdata/examples`; it also builds each once with the `verifier-safe` profile. When an object changes on purpose, `UPDATE=1` given to either target rewrites the manifests;
commit them with the change, whose effect their diff shows.

`make test-kernel` runs what a program can use in the kernel: the Go of `testdata/kernel/shared`, whose results must be
what Go gives, and the programs of `testdata/kernel/kernel.go`, which use the kernel's features. A fix or a feature that
changes what a program does adds a function or a program there, and its row in `internal/kerneltest`. CI runs them on
every kernel and toolchain it tests.

## VM workflow

E2E tests require a Linux kernel. On macOS, use a QEMU VM:

```bash
make vm        # create and boot Ubuntu 24.04 QEMU VM (wait ~60s for cloud-init)
make sync      # sync repo into the VM

# inside the VM:
cd ~/tinybpf
sudo make setup
sudo make e2e  # e2e.sh, then every example's smoke check
```

After local changes, re-run `make sync` and `make e2e` inside the VM.

## Docs site

`docs/` is published at <https://kyle.seneker.io/tinybpf/> on every push to `main`. MkDocs needs Python 3.11 or later:

```bash
make docs        # build it; a broken link fails
make docs-serve  # preview it
```

Titles and headings in `docs/` use title case. Link to files outside it by their GitHub URL, which CI checks as it does
a relative link.

## Makefile targets

Run `make help` for the full target list. See
[docs/project-layout.md](docs/project-layout.md) for the package map.
