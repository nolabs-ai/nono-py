# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

nono-py provides Python bindings for the [nono](https://github.com/nolabs-ai/nono) Rust capability-based sandboxing library. It uses PyO3/maturin to expose Rust code to Python, supporting Landlock (Linux) and Seatbelt (macOS).

## Build & Development Commands

```bash
uv sync                          # Install all dependencies (creates venv automatically)
uv run maturin develop           # Build native module (debug mode)
uv run maturin develop --release # Build native module (release mode)
```

## Testing

```bash
uv run pytest tests/ -v                        # All tests
uv run pytest tests/test_capability_set.py -v   # Single file
uv run pytest tests/test_query.py::TestQueryContextPathQueries -v  # Single class
cargo test -p nono-py-exec                     # macOS supervisor (most tests need macOS)
```

## Linting & Formatting

```bash
cargo fmt                                    # Format Rust
cargo clippy -- -D warnings                  # Lint Rust
uv run ruff format python/ tests/            # Format Python
uv run ruff check --fix python/ tests/       # Lint Python (autofix)
uv run mypy python/nono_py                   # Type check (strict mode)
uv run ty check python/                     # Type check (ty)
```

`make ci` runs the full suite: fmt-check, lint, test.

## Architecture

### Binding Layer

`src/lib.rs` is the main Rust source file. It wraps the `nono` crate's types using PyO3 `#[pyclass]`/`#[pymethods]` macros. Each Python class holds an inner Rust type (e.g., `CapabilitySet` wraps `RustCapabilitySet`). Rust `NonoError` variants map to Python exceptions: `FileNotFoundError`, `ValueError`, `OSError`, `RuntimeError`, `PermissionError`. Additional bindings live in `src/proxy.rs` (network proxy), `src/undo.rs` (snapshots), `src/policy.rs` (policy resolution), and `src/sandboxed_exec.rs`.

### macOS Command Supervisor

On macOS, `sandboxed_exec()` does not fork the Python process. `src/darwin_exec.rs` sends a request to `nono-py-supervisor`, a separate executable from the `crates/nono-py-exec` crate. The supervisor forks the command, applies Seatbelt, and stops the descendants on exit, timeout, or caller death. It reports a failure when it cannot confirm that none remain. It must never start a thread, because it forks. Linux keeps the fork path in `src/sandboxed_exec.rs`.

`build.rs` builds the supervisor into `OUT_DIR` on macOS, and maturin copies it to `nono_py/_bin/`.

### Python Package

`python/nono_py/__init__.py` re-exports everything from the native `_nono_py` module. The underscore-prefixed native module is an internal implementation detail.

`python/nono_py/_nono_py.pyi` contains type stubs that must stay in sync with the Rust API. This file is the source of truth for IDE autocompletion, mypy, and ty.

### Key Classes

- **CapabilitySet** — mutable builder: `allow_path()`, `allow_file()`, `block_network()`, `proxy_only()`
- **QueryContext** — test permissions without applying: returns dicts with `status`/`reason` keys
- **SandboxState** — JSON-serializable snapshot of a CapabilitySet for cross-process transfer
- **AccessMode** — enum: `READ`, `WRITE`, `READ_WRITE` (frozen)
- **Policy** / **ResolvedPolicy** — load and resolve `policy.json` documents
- **ProxyConfig** / **RouteConfig** / **ProxyHandle** — network filtering proxy with credential injection
- **SnapshotManager** / **SessionMetadata** — content-addressable filesystem snapshots with Merkle trees
- **apply()** — module-level function, **irreversible** OS sandbox enforcement
- **sandboxed_exec()** — run a command in a sandboxed child process

### Pure-Python Audit Module

`python/nono_py/audit.py` provides the audit log reader/writer/verifier: `AlphaRecorder`, `iter_session`, `tail_session`, `verify_log`, and typed event builders. This is a pure-Python module (no Rust), re-exported as `nono_py.audit`.

### Pure-Python Resource-Limiting Module

`python/nono_py/limited.py` runs commands under a resource limit (a memory ceiling and/or a process-count cap) by **driving the tested `nono` CLI** rather than reimplementing enforcement: `run(caps, command, memory=..., max_processes=...)`, `build_argv`, `caps_to_flags`, `find_nono_binary`, and `RunResult` (`.ok`, `.oom_killed`). It translates a `CapabilitySet` into `nono run` flags, adds `--memory` / `--max-processes`, and shells out to the CLI supervisor (cgroup v2 enforcement is binary-only, Linux-only, and needs an un-sandboxed parent that in-process `apply()` cannot be). `--memory` maps to `memory.max` (OOM-kill, exit 137 → `.oom_killed`); `--max-processes` maps to `pids.max` (over the cap the kernel refuses forks with `EAGAIN` — nothing is killed, no fixed exit code). Pure-Python (no Rust), re-exported as `nono_py.limited`. `proxy_only()` is not carried across the subprocess boundary.

**Process-cap overlap (deliberate, not redundant):** there are two process-count controls. `limited.run(max_processes=...)` → cgroup `pids.max` is a **hard, per-tree, unescapable** cap but needs cgroup v2 delegation (fails closed without it, e.g. some ECS/Fargate setups). `sandboxed_exec(max_processes=...)` → `RLIMIT_NPROC` is a **best-effort, per-UID** cap a child can escape (e.g. `setsid`) but works with no cgroup delegation and is the only process cap available on the in-process fork+sandbox path. Prefer the cgroup cap where delegation exists; use `max_processes` for `sandboxed_exec` or as a fallback. The other `sandboxed_exec` rlimits — `max_cpu_seconds` (RLIMIT_CPU), `max_file_size_bytes` (RLIMIT_FSIZE), `max_open_files` (RLIMIT_NOFILE) — have **no cgroup equivalent** and are not superseded by the cgroup work.

### Nono Dependency

The nono library is pulled from crates.io (`nono = "0.74.0"`, `nono-proxy = "0.74.0"`).

## Conventions

- Python: ruff, line-length 100, target py310, strict mypy
- Rust: edition 2024, rust-version 1.95, clippy with `-D warnings`
- Frozen PyO3 classes for immutable types (AccessMode, FsCapability, SupportInfo, CapabilitySource)
- Path validation happens at add-time in Rust (fail fast)
- Tests use `conftest.py` fixtures `temp_dir` and `temp_file` for filesystem isolation
