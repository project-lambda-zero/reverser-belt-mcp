@echo off
REM reverser-belt-mcp server launcher
REM Starts the MCP server in stdio mode for Claude Desktop / Oh My Pi / Cursor

REM Path to kuna decompiler binary (must be on PATH or set to an absolute path)
if "%KUNA_BIN%"=="" set KUNA_BIN=%~dp0tools\kuna.exe
set REVERSER_BELT_MCP_CACHE_DIR=%~dp0cache
REM Limits concurrent kuna decompiler worker processes
set REVERSER_BELT_MCP_MAX_CONCURRENT_WORKERS=2

python -m reverser_belt_mcp.server %*
