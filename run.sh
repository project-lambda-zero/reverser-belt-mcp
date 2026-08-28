#!/bin/bash
# reverser-belt-mcp server launcher
# Starts the MCP server in stdio mode

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Path to kuna decompiler binary (must be on PATH or set to an absolute path)
export KUNA_BIN="${KUNA_BIN:-$SCRIPT_DIR/tools/kuna}"
export IDA_HEADLESS_MCP_CACHE_DIR="${IDA_HEADLESS_MCP_CACHE_DIR:-$SCRIPT_DIR/cache}"
# Limits concurrent kuna decompiler worker processes
export IDA_HEADLESS_MCP_MAX_CONCURRENT_IDA="${IDA_HEADLESS_MCP_MAX_CONCURRENT_IDA:-2}"

exec python -m reverser_belt_mcp.server "$@"
