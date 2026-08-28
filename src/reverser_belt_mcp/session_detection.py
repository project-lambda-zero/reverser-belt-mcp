"""Detection tool implementations for ``IDABinarySessionManager``.

This mixin class is composed into :class:`IDABinarySessionManager` and groups
the malware/behavior/string detection style methods. Methods access host
attributes such as ``self._indices`` and ``self._require``; those are owned by
the core class.
"""

from __future__ import annotations

from typing import Any

from ._resolve import _normalize_api_name
from .guards import requires
from .lifecycle import BinaryState
from .pe_reader import PEReader
from .unsupported import unsupported_tool_response

__all__ = ["DetectionMixin"]


def _get_all_strings(rec: Any, index: Any) -> set[str]:
    import re

    unique_strings = set()
    try:
        reader = PEReader(rec.path)
        for hit in reader.iter_strings():
            unique_strings.add(hit["value"])
    except Exception:
        # Fallback strings extraction for ELF or non-PE binaries
        try:
            data = rec.path.read_bytes()
            for m in re.finditer(b'[\x20-\x7E\x09\x0A\x0D]{4,}', data):
                try:
                    val = m.group(0).decode('ascii')
                    unique_strings.add(val)
                except Exception:
                    pass
        except Exception:
            pass

    # Also merge any string references extracted from decompiler/functions index
    for e in index.entries:
        if not e.is_thunk and not e.is_library:
            unique_strings.update(e.string_refs)

    return unique_strings


class DetectionMixin:
    """Detection tool implementations for IDABinarySessionManager."""

    @requires(None)
    def detect_stack_strings(self, binary_id: str, address_or_name: str) -> dict:
        """Detect strings constructed on the stack at runtime.

        Reconstructing stack strings requires per-instruction operand
        decoding from the IDA disassembler, which the kuna backend does not
        expose, so this tool reports an unsupported status.
        """
        self._require(binary_id)
        return unsupported_tool_response(
            "detect_stack_strings",
            "Requires IDA instruction decoder; not available with kuna backend",
        )

    @requires(None)
    def generate_yara_rule(self, binary_id: str, address_or_name: str) -> dict:
        """Generate a YARA rule from a function's basic blocks.

        Byte-accurate rule generation with relocation masking requires the
        IDA instruction decoder and fixup data, which the kuna backend does
        not expose, so this tool reports an unsupported status.
        """
        self._require(binary_id)
        return unsupported_tool_response(
            "generate_yara_rule",
            "Requires IDA instruction decoder and relocation data; not "
            "available with kuna backend",
        )

    @requires(BinaryState.INDEXED)
    def capa_scan(self, binary_id: str) -> dict:
        """Evaluate 678 CAPA behavioral rules against the binary.

        Library functions (CRT helpers, vendor SDKs, FLIRT-tagged code)
        are excluded from rule evaluation so that imported behavior the
        user did not author cannot trigger CAPA matches.

        Args:
            binary_id: Opaque handle from ``open_binary``.

        Returns:
            Dict with matched capabilities, ATT&CK mappings, and per
            capability ``context`` records describing the triggering
            functions (address, name, size, and up to 3 other callees).
        """
        from .capa_rules import capa_scan
        idx = self._indices.get(binary_id)
        if not idx:
            return {"binary_id": binary_id, "matches": 0, "capabilities": []}
        user_entries = [e for e in idx.entries if not e.is_library]
        entries = [
            {"name": e.name, "callees": list(e.callees), "string_refs": list(e.string_refs)}
            for e in user_entries
        ]
        result = capa_scan(entries)
        by_name = {e.name: e for e in user_entries}
        for cap in result.get("capabilities", []):
            matched_apis = {a.lower() for a in cap.get("matched_apis", [])}
            contexts: list[dict[str, Any]] = []
            for fname in cap.get("functions", []):
                entry = by_name.get(fname)
                if entry is None:
                    continue
                other_callees = [
                    c for c in entry.callees if c.lower() not in matched_apis
                ][:3]
                contexts.append({
                    "address": f"0x{entry.address:x}",
                    "name": entry.name,
                    "size": entry.size_bytes,
                    "other_callees": other_callees,
                })
            cap["context"] = contexts
        result["binary_id"] = binary_id
        return result

    @requires(BinaryState.INDEXED)
    def resolve_api_hashes(self, binary_id: str) -> dict:
        """Resolve hash-imported API names by scanning code for constants."""
        import json
        import re

        from .api_hashes import resolve_api_hashes
        from .function_index import _strip_c_comments_and_strings

        hash_candidates: list[int] = []
        idx = self._indices.get(binary_id)
        if not idx:
            return {"binary_id": binary_id, "resolved_count": 0, "resolved": []}

        rec = self._require(binary_id)

        # Find functions that call GetProcAddress or hash-resolver patterns
        resolver_callers: set[int] = set()
        for entry in idx.entries:
            callees_lower = {c.lower() for c in entry.callees}
            if callees_lower & {"getprocaddress", "ldrgetprocedureaddress"}:
                resolver_callers.add(entry.address)

        def parse_int_literal(lit: str) -> int | None:
            # Remove suffixes
            suffix_free = lit.rstrip('uUlL')
            try:
                if suffix_free.lower().startswith('0x') or suffix_free.lower().startswith('-0x'):
                    if suffix_free.startswith('-'):
                        val = -int(suffix_free[1:], 16)
                    else:
                        val = int(suffix_free, 16)
                else:
                    val = int(suffix_free, 10)
                return val & 0xFFFFFFFF
            except ValueError:
                return None

        # Scan those functions for 32-bit immediate constants in decompiled C pseudocode
        for func_ea in resolver_callers:
            cache_file = self._cache_file(rec.sha256, f"0x{func_ea:x}")
            if not cache_file.exists():
                continue
            try:
                decompile_data = json.loads(cache_file.read_text(encoding="utf-8"))
                code = decompile_data.get("pseudocode", "")
            except Exception:
                continue

            if not code:
                continue

            stripped_code = _strip_c_comments_and_strings(code)

            # Match hex and decimal literals (including negative ones)
            hex_matches = re.findall(r'-?\b0[xX][0-9a-fA-F]+[uUlL]*\b', stripped_code)
            dec_matches = re.findall(r'-?\b[0-9]+[uUlL]*\b', stripped_code)

            for m in hex_matches + dec_matches:
                val = parse_int_literal(m)
                if val is not None:
                    if 0x1000 < val < 0xFFFFFFFF:
                        hash_candidates.append(val)

        # Deduplicate
        hash_candidates = sorted(set(hash_candidates))
        result = resolve_api_hashes(hash_candidates)
        result["binary_id"] = binary_id
        result["functions_scanned"] = len(resolver_callers)
        return result

    @requires(BinaryState.INDEXED)
    def detect_library_functions(self, binary_id: str) -> dict:
        """Aggregate library functions by detected library."""
        idx = self._indices.get(binary_id)
        if not idx:
            return {"binary_id": binary_id, "libraries": [], "total_library": 0}
        lib_funcs = [e for e in idx.entries if e.is_library]
        # Group by name prefix
        groups: dict[str, list[str]] = {}
        prefixes = [
            ("_ssl_", "OpenSSL"), ("SSL_", "OpenSSL"), ("EVP_", "OpenSSL"),
            ("_z_", "zlib"), ("deflate", "zlib"), ("inflate", "zlib"),
            ("_png_", "libpng"), ("png_", "libpng"),
            ("_jpeg_", "libjpeg"), ("jpeg_", "libjpeg"),
            ("_xml_", "libxml2"), ("xml", "libxml2"),
            ("curl_", "libcurl"), ("CURL", "libcurl"),
            ("sqlite3_", "SQLite"),
            ("_mbedtls_", "mbedTLS"), ("mbedtls_", "mbedTLS"),
            ("_gcry_", "libgcrypt"),
            ("BIO_", "OpenSSL"), ("X509_", "OpenSSL"),
            ("SHA256", "crypto"), ("MD5", "crypto"), ("AES_", "crypto"),
        ]
        crt_patterns = ["__", "_", "str", "mem", "wcs", "printf", "malloc", "free"]
        for f in lib_funcs:
            assigned = False
            for prefix, lib in prefixes:
                if f.name.startswith(prefix) or f.name.startswith("_" + prefix):
                    groups.setdefault(lib, []).append(f.name)
                    assigned = True
                    break
            if not assigned:
                if any(f.name.startswith(p) for p in crt_patterns):
                    groups.setdefault("CRT", []).append(f.name)
                else:
                    groups.setdefault("unknown", []).append(f.name)
        libraries = [
            {"name": name, "function_count": len(funcs), "functions": funcs[:10]}
            for name, funcs in sorted(groups.items(), key=lambda x: -len(x[1]))
        ]
        return {
            "binary_id": binary_id,
            "total_library": len(lib_funcs),
            "total_application": len(idx.entries) - len(lib_funcs),
            "libraries": libraries,
        }

    @requires(BinaryState.INDEXED)
    def detect_crypto_primitives(self, binary_id: str) -> dict[str, Any]:
        """Detect known crypto constants and patterns in the binary."""
        import json

        import lief

        from .detection import detect_crypto_primitives

        rec = self._require(binary_id)
        binary_path = rec.path

        # Gather data sections using LIEF
        data_bytes = []
        try:
            binary = lief.parse(str(binary_path))
            if binary is not None:
                if isinstance(binary, lief.PE.Binary):
                    imagebase = binary.optional_header.imagebase
                    for section in binary.sections:
                        chars = section.characteristics
                        # not writable = likely .rdata/.rodata (perm & 2 == 0)
                        # characteristics: 0x80000000 is write
                        if not (chars & 0x80000000):
                            content = bytes(section.content)
                            if len(content) > 1024 * 1024:
                                content = content[:1024 * 1024]
                            if content:
                                data_bytes.append((imagebase + section.virtual_address, content))
                elif isinstance(binary, lief.ELF.Binary):
                    for section in binary.sections:
                        flags = int(section.flags)
                        # not writable: SHF_WRITE is 0x1
                        if not (flags & 1):
                            content = bytes(section.content)
                            if len(content) > 1024 * 1024:
                                content = content[:1024 * 1024]
                            if content:
                                data_bytes.append((section.virtual_address, content))
        except Exception:
            pass

        # Function entries from index
        idx = self._indices.get(binary_id)
        func_entries = []
        if idx:
            func_entries = [
                {"address": f"0x{e.address:x}", "name": e.name,
                 "size_bytes": e.size_bytes, "cyclomatic_complexity": e.cyclomatic_complexity,
                 "callees": list(e.callees)}
                for e in idx.entries[:500]
            ]

        # String refs
        strings = []
        if idx:
            for e in idx.entries:
                strings.extend(e.string_refs)

        # Load decompiled pseudocode for indexed functions
        decompiled_funcs = {}
        if idx:
            for entry in idx.entries:
                cache_file = self._cache_file(rec.sha256, f"0x{entry.address:x}")
                if cache_file.exists():
                    try:
                        decompile_data = json.loads(cache_file.read_text(encoding="utf-8"))
                        code = decompile_data.get("pseudocode", "")
                        if code:
                            decompiled_funcs[entry.name] = code
                            decompiled_funcs[f"0x{entry.address:x}"] = code
                    except Exception:
                        continue

        result = detect_crypto_primitives(data_bytes, func_entries, list(set(strings)), decompiled_funcs)
        result["binary_id"] = binary_id
        return result

    @requires(BinaryState.INDEXED)
    def classify_behavior(self, binary_id: str) -> dict[str, Any]:
        """Map imported APIs to ATT&CK-aligned behavioral categories."""
        self._require(binary_id)
        index = self._indices[binary_id]
        from .api_tracer import _load_categories

        categories = _load_categories()

        # Collect normalized -> original mapping from callees AND import table
        all_apis: dict[str, str] = {}
        for e in index.entries:
            if not e.is_thunk:
                for c in e.callees:
                    all_apis[_normalize_api_name(c)] = c
        try:
            imp_data = self.imports(binary_id)
            for imp in imp_data.get('imports', []):
                name = imp['name']
                all_apis[_normalize_api_name(name)] = name
        except (RuntimeError, ValueError):
            # imports() may fail if the binary isn't fully loaded; behavioral
            # categorization still works on the callee-derived API set alone.
            pass

        results: dict[str, list[str]] = {}
        for category, apis in categories.items():
            # Normalize the category APIs for lookup
            cat_apis_norm = {_normalize_api_name(api) for api in apis}

            # Find matching APIs
            hits_norm = all_apis.keys() & cat_apis_norm
            if hits_norm:
                # Use the original name found in the binary
                results[category] = sorted(all_apis[h] for h in hits_norm)

        return {
            "binary_id": binary_id,
            "categories_detected": len(results),
            "behaviors": results,
            "total_apis_matched": sum(len(v) for v in results.values()),
        }

    @requires(BinaryState.INDEXED)
    def detect_anti_analysis(self, binary_id: str) -> dict[str, Any]:
        """Detect anti-debug, anti-VM, and anti-sandbox techniques."""
        index = self._indices[binary_id]
        rec = self._require(binary_id)

        all_apis: set[str] = set()
        for e in index.entries:
            if not e.is_thunk:
                for c in e.callees:
                    all_apis.add(_normalize_api_name(c))

        all_strings = {s.lower() for s in _get_all_strings(rec, index)}

        # Also scan import table directly
        try:
            imp_data = self.imports(binary_id)
            for imp in imp_data.get('imports', []):
                all_apis.add(_normalize_api_name(imp['name']))
        except (RuntimeError, ValueError):
            # imports() may fail if the binary isn't fully loaded; anti-analysis
            # detection still runs on the callee-derived API set alone.
            pass

        techniques: list[dict[str, Any]] = []

        # Anti-debug APIs
        anti_debug_apis = {
            'isdebuggerpresent', 'checkremotedebuggerpresent',
            'ntqueryinformationprocess', 'outputdebugstring',
        }
        hits = sorted(all_apis & anti_debug_apis)
        if hits:
            techniques.append({
                'technique': 'anti_debug_api',
                'evidence': hits,
                'mitre': 'T1622',
            })

        # Anti-VM strings
        vm_indicators = [
            'vmware', 'virtualbox', 'vbox', 'qemu', 'xen',
            'sandboxie', 'wine', 'virtual hd', 'hyper-v',
            'parallels', 'bochs',
        ]
        vm_hits = [s for s in vm_indicators if any(s in st for st in all_strings)]
        if vm_hits:
            techniques.append({
                'technique': 'vm_detection_strings',
                'evidence': vm_hits,
                'mitre': 'T1497.001',
            })

        # Timing-based detection APIs
        timing_apis = {'gettickcount', 'gettickcount64', 'queryperformancecounter', 'rdtsc'}
        timing_hits = sorted(all_apis & timing_apis)
        if timing_hits:
            techniques.append({
                'technique': 'timing_check',
                'evidence': timing_hits,
                'mitre': 'T1497.003',
            })

        # Process enumeration (sandbox detection)
        process_apis = {'createtoolhelp32snapshot', 'process32first', 'process32next', 'enumprocesses'}
        proc_hits = sorted(all_apis & process_apis)
        if proc_hits:
            techniques.append({
                'technique': 'process_enumeration',
                'evidence': proc_hits,
                'mitre': 'T1057',
            })

        return {
            "binary_id": binary_id,
            "techniques_detected": len(techniques),
            "techniques": techniques,
            "verdict": 'evasive' if len(techniques) >= 2 else ('suspicious' if techniques else 'clean'),
        }

    @requires(BinaryState.INDEXED)
    def classify_strings(self, binary_id: str, limit: int = 200) -> dict[str, Any]:
        """Structurally classify string references by format.

        Returns factual categorization -- no suspicion scoring.
        The consumer decides what matters.
        """
        import re

        index = self._indices[binary_id]
        rec = self._require(binary_id)

        unique_strings = sorted(_get_all_strings(rec, index))

        url_re = re.compile(r'https?://\S+', re.IGNORECASE)
        ip_re = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$')
        reg_re = re.compile(r'^(HKEY_|HKLM\\|HKCU\\|SOFTWARE\\)', re.IGNORECASE)
        path_re = re.compile(
            r'^([A-Za-z]:\\|\\\\|/usr/|/etc/|/tmp/|%[A-Z]+%)', re.IGNORECASE
        )
        b64_re = re.compile(r'^[A-Za-z0-9+/]{40,}={0,2}$')

        categories: dict[str, list[str]] = {
            'urls': [],
            'ip_addresses': [],
            'registry_paths': [],
            'file_paths': [],
            'base64_candidates': [],
        }

        for s in unique_strings:
            if url_re.search(s):
                categories['urls'].append(s)
            elif ip_re.match(s):
                categories['ip_addresses'].append(s)
            elif reg_re.match(s):
                categories['registry_paths'].append(s)
            elif path_re.match(s):
                categories['file_paths'].append(s)
            elif b64_re.match(s):
                categories['base64_candidates'].append(s)

        for k in categories:
            categories[k] = categories[k][:limit]

        total = sum(len(v) for v in categories.values())
        return {
            "binary_id": binary_id,
            "total_unique_strings": len(unique_strings),
            "total_classified": total,
            "categories": {k: v for k, v in categories.items() if v},
        }

