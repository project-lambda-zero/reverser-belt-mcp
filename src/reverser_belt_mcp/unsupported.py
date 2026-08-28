"""Structured response envelope for tools with no Kuna backend equivalent.

Tools tied to the previous backend's internals (microcode, typed-AST-to-SMT proofs,
decompiler warning logs) have no equivalent under the Kuna decompiler backend.
Rather than hang, crash, or return an empty string, they emit a structured
envelope so the MCP tool surface stays intact and consumers can branch on
``status``.
"""

from __future__ import annotations

from typing import Any

__all__ = ["unsupported_tool_response"]


def unsupported_tool_response(tool_name: str, reason: str) -> dict[str, Any]:
    """Build the structured envelope returned by an unsupported tool.

    Args:
        tool_name: The registered name of the tool being invoked.
        reason: A human-readable explanation of why the tool cannot run
            against the Kuna backend.

    Returns:
        A dict of the form
        ``{"status": "unsupported", "tool": tool_name, "reason": reason}``.
    """
    return {"status": "unsupported", "tool": tool_name, "reason": reason}
