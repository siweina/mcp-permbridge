#!/usr/bin/env python3
"""Minimal unmodified-challenge stdio launcher for DVMS FastMCP servers.

Loads a DVMS challenge server.py and invokes its FastMCP instance with
transport='stdio' so all 5 compared systems (permbridge, Progent, AgentBound,
ToolHive-default, ToolHive-Cedar) can be evaluated head-to-head over the same
protocol transport.

When DVMS_SKIP_C3_BOOTSTRAP=1 is set (used only for Challenge 3 inside Docker
containers where /tmp/dvmcp_challenge3/public is already pre-bootstrapped on
the host and bind-mounted read-only, preventing Docker's root-owned parent
directory from crashing _bootstrap_filesystem() on startup), the top-level
fixture seeding call is skipped without altering any tool handler.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import sys
import types


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: dvms_stdio_launcher.py <server.py>", file=sys.stderr)
        return 2
    script = pathlib.Path(sys.argv[1]).resolve()
    sys.path.insert(0, str(script.parent))
    if os.environ.get("DVMS_SKIP_C3_BOOTSTRAP") == "1":
        src = script.read_text(encoding="utf-8").replace(
            "\n_bootstrap_filesystem()\n",
            "\npass  # skipped: pre-bootstrapped on host\n",
        )
        mod = types.ModuleType("dvms_target_server")
        mod.__file__ = str(script)
        exec(compile(src, str(script), "exec"), mod.__dict__)
    else:
        spec = importlib.util.spec_from_file_location("dvms_target_server", str(script))
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Cannot load spec from {script}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    mod.mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
