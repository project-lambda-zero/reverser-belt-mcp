# reverser-belt-mcp -- Claude Code Instructions

Non-blocking binary analysis MCP server. 84 tools. Python 3.11+, kuna (Rust port of Ghidra's SLEIGH decompiler) + LIEF backend, pure-cache-reader server, filesystem-cache IPC. No commercial license.

## Repository Layout

```
src/reverser_belt_mcp/
  # Server + cache surface
  server.py            # MCP server (84 tools, pure cache reader, NEVER invokes the decompiler in-process)
  http_api.py          # HTTP transport (port 18821, REVERSER_BELT_HTTP_HOST/PORT); legacy FastMCP SSE on 18820
  cache_reader.py      # Read-only filesystem cache interface
  cache_generator.py   # Cache path + envelope helpers used by workers
  lifecycle.py         # Binary state machine + arbiter supervisor
  worker.py            # Tool dispatch router (worker side)
  __init__.py

  # Per-binary worker + backends
  binary_worker.py     # Worker process: spawns per binary, runs kuna + LIEF, writes cache
  kuna_backend.py      # kuna executable discovery (KUNA_BIN or PATH via find_kuna_binary), decompile-all --json driver
  lief_backend.py      # LIEF-driven imports, exports, segments, mitigations, entrypoint, symbols
  pe_reader.py         # Raw PE byte reader (server-side, no worker)
  pe_imports.py        # PE import-table helpers
  binary_formats.py    # PE / ELF format detection

  # Analysis surface (server-side helpers on cached kuna metadata)
  session.py           # Domain logic over cached kuna + LIEF results
  session_analysis.py  # Analysis mixin
  session_detection.py # Detection mixin
  detection.py         # Obfuscation, crypto, stack strings
  recovery.py          # Call graph, class hierarchy, xref maps
  diff.py              # Structural binary diff (server-side)
  function_index.py    # Per-binary function metadata index
  _resolve.py          # Canonical _resolve_address (kuna name forms, address_hex, aliases)

  # CFF / deobfuscation
  cff_analysis.py      # CFF signature scan, seeded emulation, deflat scaffolding
  cff_pseudocode.py    # Pseudocode reconstruction over cached kuna output
  cff_patcher.py       # Byte-level patching helpers
  cff_helpers.py       # Shared CFF utilities
  cff_techniques/
    _types.py
    dispatchers.py
    opaque_predicates.py
    signatures.py       # OLLVM, Hikari, LCG-CFF, Tigress, Themida signatures
    state_variables.py
    __init__.py
  deobfuscation/
    engine.py           # MBA rewrite engine (data-driven rules via miasm simplifier, no z3)
    emulator.py         # Concrete IR evaluator
    cff_resolver.py     # CFF resolution over deobfuscated IR
    __init__.py

  # Symbolic + IR
  miasm_tools.py       # Server-side miasm tools (disassemble, IR lift, simplify, short-range emulate)
  smt_prover.py        # Structured unsupported envelopes for legacy proof tools
  proof.py             # Same envelope surface for the proof tool group

  # Malware / capability
  api_tracer.py        # Call-site tracing (IAT direct, thunk indirect, hash resolved), capability verification
  api_hashes.py        # API hash DB (108 algorithms, 1.4M precomputed entries, 13,439 API names)
  string_decrypt.py    # CAST5 / AES / Blowfish trial decryption
  capa_rules.py        # CAPA rule evaluation engine
  unsupported.py       # {"status":"unsupported","tool":...,"reason":...} envelope helper

  # Write side
  mutations.py         # Write queue, generation counter, atomic writes

  # Cross-cutting
  config.py            # Settings from env vars (REVERSER_BELT_MCP_* names are the live launch contract)
  guards.py            # @requires decorator for state checks

data/
  crypto_sigs.json         # Cryptographic constant signatures
  hashdb.json.gz           # API hash DB (108 algorithms, 1.4M precomputed entries)
  api_names.txt            # 13,439 Windows API names from 30 system DLLs
  api_hashes.json          # Resolved hash -> name mapping
  api_categories.json      # 22 capability categories (editable)
  capa_rules.json.gz       # 678 behavioral rules (106 ATT&CK techniques)
  deobfuscation_rules.json # MBA rewrite rules across 10 categories + opaque predicates

test_binaries/
  src/                     # Test binary source code
  *.exe                    # Compiled test binaries (gitignored)

cache/                     # Per-binary analysis cache (gitignored)
```

## Architecture -- The One Rule

**server.py NEVER invokes the decompiler in-process.** No `kuna` subprocess, no LIEF parse, no binary analysis inside the MCP server process. Not today, not in a hotfix, not for one thing.

```
MCP Client -> server.py (reads cache, returns instantly)
                 | spawns via arbiter
                 v
              binary_worker.py (runs kuna + LIEF, writes results to cache)
                 |-- kuna functions --json     -> function index (index.json)
                 |-- kuna decompile-all --json -> per-function decompile cache
                 `-- LIEF                      -> imports, exports, segments, mitigations
```

The filesystem cache is the only IPC channel between server and workers. No shared memory, no sockets, no `multiprocessing.Queue`. Kill anything, restart, lose nothing.

Server-side-only tools (miasm disassembly / IR / simplify / short-range emulate, CFF signature heuristics on cached metadata, string decryption, API tracing, LIEF parsing) run inside the server process with no worker. These read raw bytes or cache; they never call kuna.

## Build and Verify

```bash
pip install -e .                                     # install package (pulls lief >=0.14.0)

# kuna is built separately (Rust toolchain).
# See https://github.com/nickcano/kuna for build instructions.
# Point at the built executable via KUNA_BIN or place it on PATH.
export KUNA_BIN=/path/to/kuna.exe

# Quality gates
python -m py_compile src/reverser_belt_mcp/*.py      # syntax check
python -m ruff check src/ --select E,F,W             # lint

# Run MCP server
python -m reverser_belt_mcp.server                   # stdio transport (default)
REVERSER_BELT_MCP_TRANSPORT=http \
  python -m reverser_belt_mcp.server                 # HTTP on 127.0.0.1:18821
```

`GET /health` returns `{"status": "ok", "tools": 84}`. `GET /tools` lists all 84.

The env-var names `REVERSER_BELT_MCP_*` and `REVERSER_BELT_HTTP_*` are the live launch contract with downstream integrations; the `IDA_` prefix is legacy but load-bearing and must not be renamed.

## Non-Negotiable Rules

See `GOLDEN_RULES.md` for the full 32-rule set. Critical ones:

### 1. No silent failures
Every `except` block either logs, writes to error file, or re-raises. `except Exception: pass` is banned.

### 2. Every tool tells the truth
- Detection tools: report what CAN trigger false positives.
- Unsupported tools: return `{"status": "unsupported", "tool": "<name>", "reason": "..."}` -- never a fabricated success payload or a silent empty result.
- Pending responses: include worker_action, worker_phase, queue_depth, human-readable message.

### 3. No god objects
session.py split into domain-focused modules (`session_analysis.py`, `session_detection.py`, plus `detection.py`, `recovery.py`, `diff.py`). 500 lines max per implementation file is the target.

### 4. Test on real binaries
Every tool must work on: small (<100KB), medium (1-5MB), large (10MB+). A tool that only works on test_crypto.exe is a demo.

### 5. Cache key determinism
Given (binary_id, tool_name, key), the cache path is always the same. No timestamps, no randomness.

### 6. Endianness is explicit
Crypto signatures have `word_size` and `endian` fields. No implicit x86 assumptions.

## Adding a New Tool

**kuna / LIEF tool (needs worker):**
1. Implement in `session.py` (or the appropriate domain mixin: `session_analysis.py`, `session_detection.py`) with the `@requires(BinaryState.INDEXED)` decorator.
2. Add dispatch entry in `worker.py` `_dispatch()`.
3. Add `@mcp.tool()` function in `server.py` that enqueues via the worker plumbing and returns cache/pending.
4. Add test against at least one real binary.
5. Update README tool count (currently 84) and the `GET /health` / `GET /tools` expectations.

**Server-side tool (no worker, instant):**
1. Implement in `miasm_tools.py`, `pe_reader.py`, `api_tracer.py`, `string_decrypt.py`, or a peer module. Read raw bytes or cache; never call kuna.
2. Add `@mcp.tool()` function in `server.py` that calls the implementation directly.
3. Keep them fast (<1s) -- they run on the single-threaded server (bounded thread pool for parallelism).

**Legacy tool with no kuna equivalent:**
Register it and return the shared unsupported envelope via `unsupported.py`. The three groups documented in README/GOLDEN_RULES (microcode, SMT proof, CTree/microcode-bound analysis) stay in the 84-tool surface but MUST return `{"status": "unsupported", ...}`.

## Adding a New Detection Signature

- Crypto: add entry to `data/crypto_sigs.json` with `name`, `bytes` (hex), `algo`, `word_size`, `endian`.
- CAPA: add rule to `data/capa_rules.json.gz` following existing format.
- API hash: regenerate `data/hashdb.json.gz` with new algorithm; `data/api_names.txt` and `data/api_hashes.json` follow.
- Deobfuscation rewrite: extend `data/deobfuscation_rules.json`; the engine in `deobfuscation/engine.py` is a generic pattern matcher, no code change needed for new rules.

## Common Mistakes

1. **Module-level heavy imports in the server** -- Import kuna, LIEF, miasm, and other analysis-heavy modules inside the functions or worker files that actually need them. Module-level imports slow server startup and violate the pure-cache-reader rule if they pull in decompiler code paths.
2. **Forgetting `_cache_key` in the queue request** -- The cache filename is derived from this key. Without it, results overwrite each other.
3. **Testing only on tiny binaries** -- A 100KB binary has 200 functions. certutil.exe has thousands. ntoskrnl has tens of thousands. Performance cliffs appear at scale.
4. **Assuming a worker is alive** -- Always go through `ensure_worker()`. Workers are cattle; the arbiter respawns them. Never hold a reference to a worker process across calls.
5. **Writing to cache without generation stamp** -- Every result dict must include `"generation": current_gen`. Without it, staleness detection breaks.
6. **Hardcoded paths** -- All paths come from `config.py`, which reads env vars. The kuna executable is located via `KUNA_BIN` or PATH (`find_kuna_binary()` in `kuna_backend.py`). No hardcoded install locations.
7. **Returning non-JSON-serializable objects** -- Everything returned from session methods must be JSON-serializable dicts / lists / primitives. No LIEF handles, no miasm expressions, no raw bytes without base64.
8. **Missing `stdin=subprocess.DEVNULL` on subprocess** -- Every `subprocess.Popen` and `subprocess.run` (kuna workers, tool subprocesses) MUST set `stdin=subprocess.DEVNULL`. Workers otherwise inherit the MCP server's stdin -- the JSON-RPC pipe -- steal client messages, and crash silently.
9. **Silent no-op instead of the unsupported envelope** -- For microcode / CTree / SMT-proof tools with no kuna equivalent, always return the structured `{"status": "unsupported", ...}` payload from `unsupported.py`. Empty results, `None`, or fabricated success payloads are banned (GOLDEN_RULES rule 16).

## Verification Checklist

Before yielding any change:
- [ ] `python -m py_compile src/reverser_belt_mcp/*.py` -- no syntax errors
- [ ] `python -m ruff check src/reverser_belt_mcp/ --select E,F,W` -- clean
- [ ] No new `except Exception: pass` introduced
- [ ] No new hardcoded paths (kuna via `KUNA_BIN` or PATH; cache via `REVERSER_BELT_MCP_CACHE_DIR`)
- [ ] No new functions with 7+ parameters
- [ ] New public functions have Google-style docstrings
- [ ] `GET /health` still reports `{"status": "ok", "tools": 84}` if the tool surface was touched
- [ ] Tool tested on at least one binary via MCP call
