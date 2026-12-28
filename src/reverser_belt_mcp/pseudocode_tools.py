"""Static analysis over already-fetched Hex-Rays pseudocode text.

These helpers do not talk to the decompiler worker: callers are expected to
fetch pseudocode via ``kuna_backend.decompile`` and hand the strings in.
The three exported helpers all return the standard success envelope
``{"status": "ready", ...}`` and never raise on empty input.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["search_pattern", "pseudocode_slice_view", "detect_dynamic_resolution"]


# ---------------------------------------------------------------------------
# API tables
# ---------------------------------------------------------------------------

# printf-family callees mapped to the zero-based index of their format-string
# argument. Anything not on this table is not scanned as a printf sink.
_PRINTF_FORMAT_ARG: dict[str, int] = {
    "printf": 0, "wprintf": 0, "vprintf": 0, "vwprintf": 0,
    "fprintf": 1, "fwprintf": 1, "vfprintf": 1, "vfwprintf": 1,
    "sprintf": 1, "swprintf": 1, "vsprintf": 1, "vswprintf": 1,
    "_snprintf": 1, "_snwprintf": 1,
    "snprintf": 2, "vsnprintf": 2,
    "syslog": 1,
}

# Command-exec APIs mapped to the argument index whose string content is the
# command line. A non-literal string in that slot is the finding.
_COMMAND_APIS: dict[str, int] = {
    "system": 0, "_wsystem": 0, "popen": 0, "_popen": 0,
    "execl": 0, "execlp": 0, "execle": 0,
    "execv": 0, "execvp": 0, "execve": 0,
    "WinExec": 0,
    "ShellExecute": 2, "ShellExecuteA": 2, "ShellExecuteW": 2,
    "ShellExecuteEx": 0, "ShellExecuteExA": 0, "ShellExecuteExW": 0,
    "CreateProcess": 1, "CreateProcessA": 1, "CreateProcessW": 1,
}

# Copy/format APIs with no explicit length bound (or that trust a caller-supplied
# length without validation). Presence anywhere is the finding.
_UNCHECKED_APIS: tuple[str, ...] = (
    "memcpy", "memmove", "strcpy", "strcat", "sprintf", "gets",
    "CopyMemory", "RtlCopyMemory",
    "lstrcpy", "lstrcpyA", "lstrcpyW",
    "lstrcat", "lstrcatA", "lstrcatW",
    "wcscpy", "wcscat", "stpcpy", "strncpy",
)

# Sizing/allocation callees whose size argument we watch for multiplication or
# shift, either inline or via a prior assignment.
_ALLOC_APIS: tuple[str, ...] = (
    "malloc", "calloc", "realloc", "alloca", "operator new",
    "HeapAlloc", "VirtualAlloc", "LocalAlloc", "GlobalAlloc",
    "memcpy", "memmove", "memset", "RtlCopyMemory",
)

# Dynamic-resolution APIs. When a function's callees include any of these we
# extract the string literals passed to them.
_RESOLVER_APIS: tuple[str, ...] = (
    "GetProcAddress",
    "LoadLibrary", "LoadLibraryA", "LoadLibraryW",
    "LoadLibraryEx", "LoadLibraryExA", "LoadLibraryExW",
    "GetModuleHandle", "GetModuleHandleA", "GetModuleHandleW",
)
_RESOLVER_SET: set[str] = set(_RESOLVER_APIS)


# ---------------------------------------------------------------------------
# Low-level lexers over C-like text
# ---------------------------------------------------------------------------

# Matches a call opener: `identifier (`. We then walk forward manually to find
# the matching close paren so nested calls do not confuse the extractor.
_CALL_OPENER_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

# String literal, optionally prefixed by L / u / u8 / U.
_STR_LITERAL_RE = re.compile(r'^(?:L|u8|u|U)?"((?:[^"\\]|\\.)*)"$')


def _find_calls(line: str, callee_names: set[str]) -> list[tuple[str, str]]:
    """Return ``(callee_name, raw_arg_text)`` for every top-level call.

    ``raw_arg_text`` is the substring between the matched call's parens with
    string literals and nested groups preserved verbatim.
    """
    out: list[tuple[str, str]] = []
    for m in _CALL_OPENER_RE.finditer(line):
        name = m.group(1)
        if name not in callee_names:
            continue
        i = m.end()
        depth = 1
        in_str = False
        esc = False
        quote = ""
        start = i
        while i < len(line) and depth > 0:
            ch = line[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == quote:
                    in_str = False
            elif ch in ('"', "'"):
                in_str = True
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        if depth == 0:
            out.append((name, line[start:i - 1]))
    return out


def _split_args(arg_text: str) -> list[str]:
    """Split on top-level commas, honoring nested () [] {} and string literals."""
    args: list[str] = []
    depth = 0
    in_str = False
    esc = False
    quote = ""
    buf: list[str] = []
    for ch in arg_text:
        if in_str:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                in_str = False
            continue
        if ch in ('"', "'"):
            in_str = True
            quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _is_literal(expr: str) -> bool:
    return bool(_STR_LITERAL_RE.match(expr.strip()))


def _extract_literal(expr: str) -> str | None:
    m = _STR_LITERAL_RE.match(expr.strip())
    return m.group(1) if m else None


# Distinguish binary `a * b` from unary pointer deref `*a`. We require an
# alnum or closing bracket on the left of `*` and something identifier-like
# on the right.
_BINARY_MUL_RE = re.compile(r"[\w\)\]]\s*\*\s*[\w\(]")
_SHIFT_RE = re.compile(r"<<")


def _looks_like_binary_mul_or_shift(expr: str) -> bool:
    return bool(_BINARY_MUL_RE.search(expr) or _SHIFT_RE.search(expr))


# Assignment whose right-hand side contains a binary multiplication or shift.
# Captures the LHS identifier so we can taint it for later size-arg use.
_MULSHIFT_ASSIGN_RE = re.compile(
    r"\b(\w+)\s*=\s*([^;]*(?:\*|<<)[^;]*);"
)


# ---------------------------------------------------------------------------
# Per-kind scanners
# ---------------------------------------------------------------------------


def _scan_format_string(lines: list[str]) -> list[dict[str, Any]]:
    """Flag printf-family calls whose format-string arg is not a literal."""
    hits: list[dict[str, Any]] = []
    names = set(_PRINTF_FORMAT_ARG)
    for lineno, line in enumerate(lines, start=1):
        for name, raw in _find_calls(line, names):
            args = _split_args(raw)
            idx = _PRINTF_FORMAT_ARG[name]
            if idx >= len(args):
                continue
            if not _is_literal(args[idx]):
                hits.append({
                    "kind": "format_string",
                    "line": lineno,
                    "snippet": line.strip(),
                    "callee": name,
                    "format_arg": args[idx],
                })
    return hits


def _scan_command_injection(lines: list[str]) -> list[dict[str, Any]]:
    """Flag exec/system/ShellExecute-family calls with a non-literal command."""
    hits: list[dict[str, Any]] = []
    names = set(_COMMAND_APIS)
    for lineno, line in enumerate(lines, start=1):
        for name, raw in _find_calls(line, names):
            args = _split_args(raw)
            idx = _COMMAND_APIS[name]
            if idx >= len(args):
                continue
            if not _is_literal(args[idx]):
                hits.append({
                    "kind": "command_injection",
                    "line": lineno,
                    "snippet": line.strip(),
                    "callee": name,
                    "command_arg": args[idx],
                })
    return hits


def _scan_unchecked_length(lines: list[str]) -> list[dict[str, Any]]:
    """Flag any use of memcpy/memmove/strcpy/strcat/sprintf/gets/CopyMemory."""
    hits: list[dict[str, Any]] = []
    names = set(_UNCHECKED_APIS)
    for lineno, line in enumerate(lines, start=1):
        for name, raw in _find_calls(line, names):
            hits.append({
                "kind": "unchecked_length",
                "line": lineno,
                "snippet": line.strip(),
                "callee": name,
                "call_args": raw.strip(),
            })
    return hits


def _scan_integer_overflow(lines: list[str]) -> list[dict[str, Any]]:
    """Flag `*` or `<<` feeding a size/len/count/alloc argument.

    Two patterns are recognised:
      * Inline: ``malloc(n * 4)`` -- the alloc/copy call itself contains a
        binary multiplication or shift in its argument list.
      * Assignment-then-use: ``v = n * 4; malloc(v);`` -- a preceding
        statement assigns a multiplied/shifted value to ``v`` and a later
        alloc/copy call references ``v``.
    """
    hits: list[dict[str, Any]] = []
    tainted: dict[str, int] = {}
    alloc_names = set(_ALLOC_APIS)
    for lineno, line in enumerate(lines, start=1):
        # Record any assignment whose RHS uses `*` or `<<`.
        for m in _MULSHIFT_ASSIGN_RE.finditer(line):
            lhs = m.group(1)
            rhs = m.group(2)
            if _looks_like_binary_mul_or_shift(rhs):
                tainted[lhs] = lineno

        # Inspect alloc/copy calls on this line.
        for name, raw in _find_calls(line, alloc_names):
            if _looks_like_binary_mul_or_shift(raw):
                hits.append({
                    "kind": "integer_overflow",
                    "line": lineno,
                    "snippet": line.strip(),
                    "callee": name,
                    "size_arg": raw.strip(),
                    "source": "inline",
                })
                continue
            for arg in _split_args(raw):
                for tok in re.findall(r"\b\w+\b", arg):
                    if tok in tainted:
                        hits.append({
                            "kind": "integer_overflow",
                            "line": lineno,
                            "snippet": line.strip(),
                            "callee": name,
                            "size_arg": arg,
                            "source": "tainted_assignment",
                            "assigned_var": tok,
                            "assigned_at": tainted[tok],
                        })
                        break
    return hits


# Free of a bare identifier: ``free(x)``. We only track identifier args so we
# do not chase field expressions across a scope we cannot model.
_FREE_CALL_RE = re.compile(r"\bfree\s*\(\s*(\w+)\s*\)")


def _scan_use_after_free(lines: list[str]) -> list[dict[str, Any]]:
    """Flag either a double free or a subsequent use of a freed identifier."""
    hits: list[dict[str, Any]] = []
    freed: dict[str, int] = {}
    for lineno, line in enumerate(lines, start=1):
        # First, check every currently freed var for use on this line.
        for var in list(freed):
            if not re.search(rf"\b{re.escape(var)}\b", line):
                continue
            # Second free of the same var -> double free.
            if re.search(rf"\bfree\s*\(\s*{re.escape(var)}\s*\)", line):
                hits.append({
                    "kind": "double_free",
                    "line": lineno,
                    "snippet": line.strip(),
                    "var": var,
                    "freed_at": freed[var],
                })
                del freed[var]
                continue
            # Reassignment clears the taint: ``x = malloc(...)`` etc.
            if re.search(rf"(?<!=)\b{re.escape(var)}\s*=(?!=)", line):
                del freed[var]
                continue
            # Any other reference is a use-after-free.
            hits.append({
                "kind": "use_after_free",
                "line": lineno,
                "snippet": line.strip(),
                "var": var,
                "freed_at": freed[var],
            })
            del freed[var]

        # Record fresh frees introduced by this line.
        for m in _FREE_CALL_RE.finditer(line):
            freed[m.group(1)] = lineno
    return hits


# use_after_free and double_free are produced by the same scanner. We only run
# it once per function and then filter by requested kind.
_SCANNERS: dict[str, Any] = {
    "format_string": _scan_format_string,
    "command_injection": _scan_command_injection,
    "unchecked_length": _scan_unchecked_length,
    "integer_overflow": _scan_integer_overflow,
    "use_after_free": _scan_use_after_free,
    "double_free": _scan_use_after_free,
}

_ALL_KINDS: tuple[str, ...] = tuple(_SCANNERS)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def search_pattern(functions: list[dict[str, Any]],
                   pattern_kinds: list[str] | None = None) -> dict[str, Any]:
    """Scan each function's pseudocode for vulnerability patterns.

    Args:
        functions: list of ``{"name","address","pseudocode"}`` dicts. Missing
            or empty ``pseudocode`` entries are skipped silently.
        pattern_kinds: subset of the supported kinds -- ``format_string``,
            ``command_injection``, ``unchecked_length``, ``integer_overflow``,
            ``use_after_free``, ``double_free``. Defaults to all.

    Returns:
        ``{"status": "ready", "total": N, "matches": [ ... ]}``
    """
    if pattern_kinds is None:
        want: set[str] = set(_ALL_KINDS)
    else:
        want = {k for k in pattern_kinds if k in _SCANNERS}

    # Deduplicate by scanner identity so uaf/double_free share one pass.
    scanners: dict[int, Any] = {}
    for k in want:
        fn = _SCANNERS[k]
        scanners[id(fn)] = fn

    matches: list[dict[str, Any]] = []
    for entry in functions:
        text = entry.get("pseudocode") or ""
        if not text:
            continue
        lines = text.splitlines()
        fn_name = entry.get("name", "")
        fn_addr = entry.get("address", "")
        for scanner in scanners.values():
            for hit in scanner(lines):
                if hit["kind"] not in want:
                    continue
                matches.append({
                    "function": fn_name,
                    "address": fn_addr,
                    **hit,
                })
    return {"status": "ready", "total": len(matches), "matches": matches}


def pseudocode_slice_view(pseudocode: str,
                          focus_callee: str = "",
                          focus_address: str = "",
                          context: int = 6) -> dict[str, Any]:
    """Return `+/- context` line windows around lines matching a focus token.

    If neither ``focus_callee`` nor ``focus_address`` is given, the first
    ``2 * context + 1`` lines are returned as a single anchor-less slice so
    the caller still gets a usable head view.
    """
    lines = pseudocode.splitlines()
    if not lines:
        return {"status": "ready", "slices": [], "match_count": 0}

    if context < 0:
        context = 0

    if not focus_callee and not focus_address:
        window = lines[: 2 * context + 1]
        return {
            "status": "ready",
            "slices": [{"anchor": "", "start_line": 1, "lines": window}],
            "match_count": 0,
        }

    slices: list[dict[str, Any]] = []
    match_count = 0
    for lineno, line in enumerate(lines, start=1):
        anchor: str | None = None
        if focus_callee and focus_callee in line:
            anchor = focus_callee
        elif focus_address and focus_address in line:
            anchor = focus_address
        if anchor is None:
            continue
        match_count += 1
        start = max(1, lineno - context)
        end = min(len(lines), lineno + context)
        slices.append({
            "anchor": anchor,
            "start_line": start,
            "lines": lines[start - 1:end],
        })
    return {"status": "ready", "slices": slices, "match_count": match_count}


def detect_dynamic_resolution(index_entries: list[dict[str, Any]],
                              pseudocode_by_name: dict[str, str]) -> dict[str, Any]:
    """Find functions performing dynamic API/DLL resolution.

    A function qualifies when any of its ``callees`` names a resolver API
    (GetProcAddress, LoadLibrary*, GetModuleHandle*). For each such function
    we then parse its pseudocode (if provided) and extract the string literal
    passed to the resolver -- the API name for GetProcAddress (arg index 1),
    the DLL name for the LoadLibrary/GetModuleHandle family (arg index 0).
    Missing pseudocode leaves ``apis`` empty but still reports the function.
    """
    resolvers: list[dict[str, Any]] = []
    for entry in index_entries:
        callees = entry.get("callees") or ()
        used = sorted({c for c in callees if c in _RESOLVER_SET})
        if not used:
            continue
        name = entry.get("name", "")
        addr = entry.get("address", "")
        pseudo = pseudocode_by_name.get(name, "") or ""
        apis: list[str] = []
        if pseudo:
            for line in pseudo.splitlines():
                for call, raw in _find_calls(line, _RESOLVER_SET):
                    args = _split_args(raw)
                    idx = 1 if call.startswith("GetProcAddress") else 0
                    if idx >= len(args):
                        continue
                    lit = _extract_literal(args[idx])
                    if lit is not None:
                        apis.append(lit)
        resolvers.append({
            "function": name,
            "address": addr,
            "apis": apis,
            "resolver_calls": used,
        })
    return {"status": "ready", "total": len(resolvers), "resolvers": resolvers}
