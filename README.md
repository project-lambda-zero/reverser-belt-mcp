<p align="center">
  <img src="assets/reverser-belt.jpg" alt="Reverser Belt MCP" width="280"/><br/>
  <sub>she has crippling depression from staring at OLLVM-flattened control flow graphs all day</sub>
</p>

<h1 align="center">Reverser Belt MCP</h1>

<p align="center">
  <strong>84 tools. Non-blocking. Multi-format. Kuna + LIEF backend, no license required.</strong>
</p>

---

## What is this

Every binary-analysis MCP server that exists right now is dogwater. You call decompile, the server freezes for 30 seconds, your agent sits there staring at the ceiling. One agent per binary. It's like using a payphone in 2026.

This one doesn't do that. Every single tool either gives you the answer immediately from cache or tells you exactly what's happening: "worker is indexing the binary, give me a few seconds." Then it processes in the background while you go do other things. Ten agents can hammer the same binary simultaneously and nobody blocks anyone.

The decompiler backend is [kuna](vendor/kuna) -- a Rust reimplementation of Ghidra's SLEIGH-based decompiler -- paired with [LIEF](https://lief.re/) for PE/ELF structural metadata (imports, exports, segments, mitigations). No commercial license required at all. The server process itself never invokes the decompiler; workers run kuna and LIEF and write results to disk, and the server only reads the cache.

84 tools. CAPA rules. YARA generation. Miasm symbolic execution. CFF detection heuristics. Multi-format (PE, ELF). API hash resolution (108 algorithms, 1.4M precomputed entries). Encrypted string decryption. Capability verification. Function decompilation via kuna's `decompile-all --json` load-once model with per-function watchdogs.

## Why this exists and why it's different

Other binary-analysis MCPs give you `decompile` and maybe `list_functions`. That's it. They're wrappers around one API call.

This one is a **cyber reasoning engine**. It decompiles, traces call graphs, decrypts strings, resolves API hashes, verifies capabilities, generates detection rules, and classifies malware behavior. And it does all of this without blocking your agent for a single millisecond.

The architecture difference:

| Other MCPs | This MCP |
|-----------|----------|
| Server invokes the decompiler in-process | Server is a pure cache reader. Workers run kuna + LIEF out-of-process. |
| One request blocks everything | Every request returns instantly (cached or pending) |
| One binary at a time | Arbiter manages worker pool, LRU eviction, auto-restart |
| Crashes lose state | Atomic writes, orphan recovery, exponential-backoff retries |
| Commercial license required | AGPL stack end-to-end: kuna (Apache), LIEF (Apache), miasm (GPL) |
| x86 PE only | PE + ELF. x86_32, x86_64, ARM, AArch64. |

## Quick Start

```bash
git clone https://github.com/echel0nn/reverser-belt-mcp
cd reverser-belt-mcp
pip install -e .

# Fetch the pinned kuna backend (one time; also runs on first server start)
reverser-belt-install-kuna
```

The first server start provisions the pinned `kuna` build automatically: it downloads the per-platform archive (the `kuna` binary plus its SLEIGH `specs/`) into a per-user cache and verifies it against a recorded sha256. `reverser-belt-install-kuna` does the same step up front. No Rust toolchain required. If no published archive exists yet for your platform, the command prints exactly how to supply one (see overrides below).

Overrides (environment variables):
- `KUNA_BIN` -- path to an existing `kuna` binary, or a directory containing it; skips the download entirely.
- `REVERSER_BELT_KUNA_DIR` -- directory for the managed install (default: the per-user cache dir).
- `REVERSER_BELT_NO_AUTO_INSTALL=1` -- disable the first-start download (air-gapped hosts; pair with `KUNA_BIN`).
- `REVERSER_BELT_KUNA_ARCHIVE` -- install from a local `.tar.gz` you built or mirrored; or `REVERSER_BELT_KUNA_URL` + `REVERSER_BELT_KUNA_SHA256` for a self-hosted mirror.

The kuna source is vendored under [`vendor/kuna`](vendor/kuna); release archives are cross-built by `.github/workflows/kuna-release.yml`. `pip install -e .` pulls `lief>=0.14.0` as a runtime dependency. No commercial license.

MCP config:

```json
{
  "reverser-belt-mcp": {
    "command": "python",
    "args": ["-m", "reverser_belt_mcp.server"],
    "env": {
      "PYTHONPATH": "/path/to/reverser-belt-mcp/src",
      "KUNA_BIN": "/path/to/kuna.exe",
      "REVERSER_BELT_MCP_CACHE_DIR": "/path/to/reverser-belt-mcp/cache"
    }
  }
}
```

For the HTTP transport (used by AILA and any long-lived integration that needs to survive client disconnects):

```bash
REVERSER_BELT_MCP_TRANSPORT=http python -m reverser_belt_mcp.server
# Listens on http://127.0.0.1:18821 (env REVERSER_BELT_HTTP_PORT, host REVERSER_BELT_HTTP_HOST)
# The legacy FastMCP SSE transport is still available on port 18820 via
# REVERSER_BELT_MCP_PORT, but AILA and other production integrations should use
# the HTTP transport on 18821.
```

`GET /health` returns `{"status": "ok", "tools": 84}`. `GET /tools` lists all 84.

## What actually works today

The 6 VR-critical signals return real `{"status": "ok", ...}` data on every supported binary:

- `capa_scan` -- CAPA rules over kuna function bodies + LIEF imports/exports.
- `classify_behavior` -- rule-driven behavior tags derived from imports, exports, and matched capabilities.
- `imports` -- LIEF-parsed import table (PE + ELF).
- `exports` -- LIEF-parsed export table.
- `checksec` -- LIEF-parsed mitigations (NX, ASLR, CFG, RELRO, PIE, canary, etc.).
- `binary_survey` -- top-level structural summary (format, arch, entrypoint, sections, entropy).

Function-level analysis:

- `list_functions`, `get_function`, `decompile_function` -- driven by kuna's function index and `decompile-all --json`. Results are cached under `cache/<sha256>/decompile/0x<ea>.json`.
- Call graph, xrefs, string extraction, entropy, segment map.
- CAPA scan, YARA generation, stack string extraction, protocol state-machine heuristics (where kuna metadata is enough).
- API hash resolution (108 algorithms, 1.4M precomputed entries), API call-site tracing, capability verification.
- Miasm-driven multi-arch disassembly, IR lifting, expression simplification, and short-range symbolic execution. Server-side, no worker.

## Unsupported tools

Every tool that depended on the microcode engine or CTree AST from the previous commercial backend is still registered (so the 84-tool surface is intact) but now returns:

```json
{"status": "unsupported", "tool": "<name>", "reason": "..."}
```

Three groups:

**Microcode tools (8)** -- `get_microcode`, `query_ctree`, `trace_dataflow`, `def_use`, `value_ranges`, `hexrays_warnings`, `pseudocode_slice_view`, `interprocedural_taint`.
Reason: *Requires the microcode engine from the previous commercial backend; not available with kuna.*

**SMT proof tools (5)** -- `prove_bounds_sufficient`, `prove_predicate_opaque`, `prove_equivalence`, `prove_overflow`, `assess_exploitability`.
Reason: *Requires the CTree AST from the previous commercial backend for SMT encoding; not available with kuna.*

**CTree / microcode-bound analysis (6)** -- `search_pattern`, `constrained_reachability`, `recover_cfg`, `detect_protocol_state_machine`, `detect_obfuscation`, `detect_dynamic_resolution`.
Reason: *Requires the CTree or microcode engine from the previous commercial backend, not exposed by kuna.*

If you need any of those signals, the response envelope makes the missing capability explicit rather than pretending to answer. Kuna does expose per-function pcode and its own SLEIGH IR; adding native equivalents against that IR is future work.

## Architecture

```
Your Agent (Claude / Cursor / AILA / whatever)
  |
  | MCP protocol (stdio or HTTP)
  v
server.py (84 tools, reads cache, never runs the decompiler in-process)
  |
  |-- ThreadPoolExecutor (max_workers=8, server-side analysis)
  |-- Arbiter thread (supervisor, reaps dead workers, exponential-backoff retries)
  |-- Cache reader (filesystem is the only IPC channel)
  |-- Atomic queue consumption (rename-then-read, no data loss)
  |-- Thread-safe lifecycle manager (_state_lock on all shared state)
  |
  |-- Server-side tools (no worker needed):
  |     |-- Miasm (4): disassemble, IR lift, simplify, emulate
  |     |-- CFF detection: signature-based heuristics on cached kuna metadata
  |     |-- Decrypt (2): per-function, whole-binary string decryption
  |     |-- API tracing (3): call sites, hash xrefs, capability verification
  |     |-- Binary format parsers via LIEF: PE + ELF
  |     `-- Deobfuscation engine: MBA rules, pattern matcher, concrete IR evaluator
  |
  | spawns one subprocess per binary (stdin=DEVNULL, isolated from MCP pipe)
  v
binary_worker.py (runs kuna + LIEF, writes results to cache)
  |
  |-- Lifecycle: REGISTERED -> READY -> INDEXED
  |-- kuna functions --json  -> function index (index.json)
  |-- kuna decompile-all --json  -> per-function decompile cache
  |     (load-once model; per-function watchdog isolates hangs so a single
  |      pathological function no longer bricks the whole binary)
  |-- LIEF -> imports, exports, segments, mitigations, entrypoint, symbols
  |-- detection.py (crypto, obfuscation heuristics, stack strings)
  `-- recovery.py (call graph, xref maps)
```

The server process never invokes the decompiler. Workers do the heavy lifting via kuna and LIEF. Kill anything, restart it, lose nothing: everything is cached to disk with atomic writes. Cache-file JSON schemas are unchanged from the previous backend, so the public HTTP surface stays identical for downstream consumers.

## All 84 Tools

**Binary Lifecycle (6)** -- open, close, list, poll, metadata, worker status.

**Function Analysis (8)** -- decompile via kuna, batch decompile, list, xrefs to/from, call graph, call chain, stack frame.

**Binary Properties (6)** -- segments, checksec, imports, exports, survey, entropy. LIEF-backed.

**Vulnerability Research (3)** -- these three return the `unsupported` envelope described above (`search_pattern`, `assess_exploitability`, `interprocedural_taint`).

**SMT Proofs (5)** -- all return `unsupported` (see above).

**Obfuscation (2)** -- `detect_obfuscation` and `recover_cfg` return `unsupported`. Signature-based CFF detection on cached metadata is still available under CFF Analysis.

**Malware Analysis (7)** -- behavior classification, anti-analysis detection, string classification, dynamic resolution (`unsupported`), crypto constants, API hash resolution (108 algorithms, 1.4M entries), library detection.

**Detection Databases (4)** -- CAPA (678 rules), stack strings (virtual buffer, all MOV widths), YARA generation (per-BB fixup masking), protocol state machines (`unsupported`).

**Microcode Deep Analysis (8)** -- all return `unsupported`.

**Symbolic Execution (3)** -- path feasibility, path finding, constrained reachability (`unsupported`; the first two remain on miasm/angr where available).

**Binary Diffing (3)** -- structural diff, function diff, security-ranked survey. All server-side from cache.

**C++ Recovery (2)** -- class hierarchy from vtable heuristics, protocol detection (best-effort without CTree taint).

**Function Similarity (2)** -- structure-hash similarity, cross-binary correlation.

**Miasm (4)** -- multi-arch disassembly, IR lifting, expression simplification, short-range symbolic execution. Server-side. No worker. Supports x86_32, x86_64, ARM, AArch64.

**CFF Analysis (5)** -- CFG assembly via miasm `dis_multiblock`, CFF signature heuristics (OLLVM, Hikari, LCG-CFF, Tigress, Themida), signature-based batch CFF scan, seeded concrete emulation, recursive deflat scaffolding. The deep deflattening path that required the old commercial microcode engine returns `unsupported`.

**Decrypt & API Tracing (5)** -- encrypted string decryption (CAST5/AES/Blowfish, multi-cipher trial), API call-site tracing (IAT direct, thunk indirect, hash resolved), hash xref tracing, capability verification (22 categories from editable `api_categories.json`).

**Deobfuscation Engine** -- MBA rewrite rules across 10 categories (XOR, ADD, SUB, AND, OR, MUL, BNOT, NEG, constant fold, predicates) plus opaque-predicate rules. Data-driven: rules are JSON, engine is a generic pattern matcher with commutativity support. No z3; uses miasm's simplifier.

**API Hash Resolution** -- 108 algorithms cloned from OALabs/HashDB. 13,439 Windows API names from 30 system DLLs. 1.4M precomputed hash entries in `hashdb.json.gz`. Auto-detect which algorithm a binary uses.

**Mutations (8)** -- rename function/variable, set comment, set function/variable type, patch bytes/assemble. Write-safe with generation counter, multi-agent queue, atomic file writes.

## Binary Format Support

The server-side tools (CFF heuristics, decrypt, API tracing, capability scan) work on raw binary bytes. LIEF-backed structural metadata covers:

| Format | Detection | Code Section | Architecture |
|--------|-----------|-------------|-------------|
| PE (.exe/.dll/.sys) | MZ magic | `.text` or first `IMAGE_SCN_MEM_EXECUTE` | x86_32, x86_64, ARM, AArch64 |
| ELF (Linux/Android) | `\x7fELF` magic | `.text` or first `SHF_EXECINSTR` | x86_32, x86_64, ARM, AArch64, MIPS |

Mach-O is not currently claimed as working on the kuna + LIEF backend; adding parity is future work.

## Concurrency & Durability

This isn't a toy. It's built for production multi-agent workloads:

- **Atomic queue consumption**: worker renames queue to `.processing` before reading. Server appends to a fresh file. No data loss.
- **Thread-safe lifecycle**: `_state_lock` guards all shared state. Arbiter thread and request handlers never race.
- **Crash recovery**: orphaned `.processing` files are recovered on worker restart. Transient failures are retried with exponential backoff. Kuna runs per-function watchdogs, so a single pathological function no longer bricks the whole binary; the old permanent-lockout-after-3-crashes behavior is gone.
- **Atomic cache writes**: `tmp` + `os.replace`. A daemon thread killed mid-write leaves no corrupt JSON.
- **Error caching**: failed tool results written to the standard cache path. No infinite re-queue loops.
- **Thread pool**: `ThreadPoolExecutor(max_workers=8)` for server-side tools. Bounded concurrency.
- **`stdin=DEVNULL`**: workers never inherit the MCP server's JSON-RPC pipe. Root cause of every "worker dies silently" bug in other implementations.

## Performance

Benchmarks against the kuna + LIEF backend are pending regeneration and are not published here yet. The previous README shipped numbers measured against a different decompiler backend; those numbers no longer describe this system and have been removed rather than restated inaccurately. Refer to `GET /health` and per-tool cache timestamps for live timing on your own binaries.

## What this is NOT

- **Not a commercial-license wrapper.** Kuna is a Rust reimplementation of Ghidra's SLEIGH decompiler; this project is fully open-source end-to-end.
- **Not a plugin bundle.** Ships capabilities, not dependencies you have to install.
- **Not an agent.** Pure tool delivery. Your agent does the thinking.
- **Not a GUI.** Headless. For LLMs and automation.
- **Not PE-only.** PE + ELF. Multi-arch.

## Standing on the shoulders of giants

Everything reimplemented from scratch. No code copied. Just inspired by brilliant people who solved these problems first:

| Project | What we learned | License |
|---|---|---|
| [kuna](vendor/kuna) | Ghidra-ported SLEIGH decompiler that replaces the commercial backend | Apache-2.0 |
| [LIEF](https://lief.re/) | PE/ELF parsing for imports, exports, segments, mitigations | Apache-2.0 |
| [CAPA](https://github.com/mandiant/capa) | 678 behavioral rules + 106 ATT&CK technique mappings | Apache-2.0 |
| [FLOSS](https://github.com/mandiant/flare-floss) | Stack string detection via virtual buffer + MOV width handling | Apache-2.0 |
| [miasm](https://github.com/cea-sec/miasm) | Multi-arch disassembly, IR lifting, symbolic execution, expression simplification | GPLv2 |
| [angr](https://github.com/angr/angr) | Symbolic execution engine for path feasibility | BSD |
| [D-810](https://github.com/RolfRolles/d810) | MBA rewrite rules, CFF unflattening patterns, opaque-predicate catalog | GPL |
| [OALabs HashDB](https://github.com/OALabs/hashdb) | 108 hash algorithm definitions, precomputed API hash database | MIT |
| [mkYARA](https://github.com/fox-it/mkYARA) | Operand wildcarding for YARA generation | MIT |
| [VulFi](https://github.com/Accenture/VulFi) | Dangerous-function xref patterns | MIT |
| [Diaphora](https://github.com/joxeankoret/diaphora) | Structure hashing for cross-binary function similarity | GPL |
| [FindCrypt](https://github.com/d3v1l401/FindCrypt-Ghidra) | Crypto constant signature database | GPL |

## License

AGPL-3.0. Non-commercial.

miasm: GPLv2. kuna: Apache-2.0. LIEF: Apache-2.0.

---

<p align="center"><em>84 tools. Zero blocking. Ship it.</em></p>
