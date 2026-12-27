# Contributing / Development

Start with the [project layout](docs/project-layout.md) to find the relevant package and tests.
[Architecture](docs/architecture.md) explains how a Go package becomes a BPF object.
Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
Use the [security reporting process](SECURITY.md) for vulnerabilities.

## Setup

A checkout includes the root module and a Go workspace for the examples. Use the versions in
[toolchain.env](toolchain.env). See [Toolchain Install](docs/getting-started.md) for manual and container
options. If you use the setup script, review its [system changes](docs/getting-started.md#automated)
before running `make setup` on macOS or `sudo make setup` on Debian or Ubuntu.

```bash
make doctor
make test
```

`make doctor` builds `./tinybpf` and prints the selected tools. Tests need LLVM and use checked-in TinyGo
fixtures. Building examples from Go also needs TinyGo. See [Docs site](#docs-site) for documentation-only work.

When changing supported versions, update `toolchain.env` and the [support matrix](docs/support-matrix.md)
together. The setup script, Dockerfile, Makefile, and CI read the environment file. CI checks the documented
versions and `doctor` output against it. `GO_VERSION` is the newest supported Go, which builds releases. The
oldest is the `go` line of `go.mod`.

## Conventions

- Run `make lint` before every `git push`.
- Use one-line conventional commits (`type(scope): subject`) without a body
  or `Co-Authored-By` trailer.
- Register each transform stage in `internal/transform/stages.go`, implement it in `pass_<name>.go`, and
  add its row to [Architecture](docs/architecture.md). Report independent errors together. Stop immediately
  when a failed rewrite leaves the module partially modified.
- Describe errors in terms of the Go program. Include the Go line when available and give a hint with
  the next action. Flag unexpected compiler failures as tinybpf bugs. Print progress only with `--verbose`
  and prefix warnings with `warning:`.
- [Fail loud on partial match](docs/architecture.md#fail-loud-on-partial-match). If a pass recognizes a
  construct but cannot parse it, return an error.
- Regenerate derived files with `make generate`. `internal/transform/gen.go` reads the kernel's `bpf.h` to
  generate `internal/transform/bpfhelpers_gen.go` and the helper, map type, and context declarations in `bpf/`.
  `tinybpf generate` writes the example loaders. CI checks for differences after regeneration.

## Running tests

Choose checks for the change you're making. Run `make help` for the full list.

| Command | What it checks |
|---------|----------------|
| `make test` | Unit tests and the kitchen sink object against its manifest |
| `make check` | Lint and unit tests |
| `make test-examples` | Reproducible builds and manifests for amd64 and arm64, plus builds with the `verifier-safe` profile |
| `./scripts/verify-examples.sh --build-only` | One build of each example and offline validation on the host |
| `make cover` and `make bench` | Coverage and transform benchmarks |
| `make test-kernel` | Program behavior on the running Linux kernel, with root privileges |
| `make e2e` | The manual compile and load path followed by each example's smoke check on Linux |

### Fixtures and manifests

`make fixtures` regenerates `testdata/tinygo_*.ll` in the pinned TinyGo container image using Docker or
Podman. CI checks that the files match. `CONTAINER=none` uses the local compiler and architecture instead,
which is useful for testing another toolchain but can change paths and target details.

`make test` checks the programs, helper and kfunc calls, map definitions, variables, and CO-RE relocations in
[testdata/kitchensink.manifest](testdata/kitchensink.manifest). `make test-examples` builds each example twice
per architecture without the cache and compares the bytes and [manifests](testdata/examples/).
For an intentional change, run `make test UPDATE=1` or `make test-examples UPDATE=1`. Review the manifest
diff and include the expected changes with the implementation.

### Kernel behavior

For changes to program behavior, add a case in [testdata/kernel](testdata/kernel/) and register it in
[internal/kerneltest](internal/kerneltest/). Shared functions check that BPF results match ordinary Go.
Kernel-specific programs exercise interfaces such as iterators, timers, and `freplace`. Programs for network
hooks run on real sockets, and their checks look at what those then do. A program without a check is only loaded.

Run privileged tests on a dedicated Linux test host or VM. Some examples change network filters, deny
`bpf()`, or replace the scheduler while running. [E2E CI](.github/workflows/e2e.yml) also runs the
scaffold and tutorial checks separately from `make e2e`.

## VM workflow

On macOS, `make vm` boots an Ubuntu 24.04 guest with QEMU. The first boot uses your public SSH key from
`~/.ssh/id_ed25519.pub` or `~/.ssh/id_rsa.pub`. Wait for cloud-init and SSH before syncing.

```bash
make vm
make sync
ssh -p 2222 ubuntu@localhost
```

In the guest, install the toolchain once, then run the checks you need.

```bash
cd ~/tinybpf
sudo make setup
make doctor
make e2e
```

After edits, run `make sync` on the **host** and repeat the checks in the **guest**. Sync overlays the
checkout, so files deleted on the host can remain in the guest.

## Docs site

[docs/](docs/) is published at <https://kyle.seneker.io/tinybpf/> on pushes to `main` that change the site.
Use Python 3.11 or later. The Makefile installs the pinned requirements in `.docs-venv`.

```bash
make docs
./scripts/check-doc-links.sh
make docs-serve
```

`make docs` builds in strict mode. The link script also checks repository paths outside the site.
The preview server stays in the foreground until Ctrl+C. Keep titles and headings in `docs/` in title
case. Link between pages with relative `.md` paths. Use full GitHub URLs for files outside `docs/`.

Four pages have additional checks.

- [Architecture](docs/architecture.md) lists the transform stages in execution order. Run
  `go test ./internal/transform` when changing the tables.
- [Support Matrix](docs/support-matrix.md#program-sections) lists the program sections. `make test` checks the table
  against the examples and the kernel tests, and `make test UPDATE=1` rewrites it.
- [Tutorial](docs/tutorial.md) supplies the source for [tutorial-smoke.sh](scripts/tutorial-smoke.sh).
  The script extracts the first three Go blocks (program, command, and unchecked lookup), the first JSON
  block, and the lookup through the return after the update. Keep the script in sync when changing the
  walkthrough. On the Linux test host run `sudo ./scripts/tutorial-smoke.sh`. For scaffold changes run
  `sudo ./scripts/scaffold-smoke.sh` as well.
- [Testing Programs](docs/testing.md) supplies the source for [testing-smoke.sh](scripts/testing-smoke.sh), which
  extracts the first JSON block and the first, second, and fifth Go blocks. The fifth tests the tutorial's program.
  Run `sudo ./scripts/testing-smoke.sh` when changing either page.
