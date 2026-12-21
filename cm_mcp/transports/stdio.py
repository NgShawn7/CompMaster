"""Stdio JSON-RPC 2.0 transport with thread-safe framing, binary stdio & multi-client leases."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sys
import threading
from typing import Any, Dict, Optional

from cm_mcp import lifecycle
from cm_mcp.protocol import McpServer, make_error

_STDOUT_LOCK = threading.Lock()


def _enable_windows_binary_stdio() -> None:
    if os.name != "nt":
        return
    try:
        import msvcrt  # type: ignore

        for stream in (sys.stdin, sys.stdout):
            try:
                msvcrt.setmode(stream.fileno(), os.O_BINARY)
            except (AttributeError, OSError, io.UnsupportedOperation):
                pass
    except Exception:
        pass


def send_json_rpc(msg: Dict[str, Any], out_stream: Any = None) -> None:
    line = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    target = out_stream if out_stream is not None else sys.stdout.buffer
    with _STDOUT_LOCK:
        target.write(line)
        target.flush()


def serve_stdio(
    server: McpServer,
    state_dir: Optional[Path] = None,
    keep_daemon: bool = False,
    client_name: str = "stdio",
    in_stream: Any = None,
    out_stream: Any = None,
) -> int:
    lifecycle.set_keep_daemon(keep_daemon)
    if state_dir is None:
        state_dir, _ = server.backend.ensure_ready(False)
    lifecycle.register_client_lease(Path(state_dir), client_name=client_name)

    if in_stream is None and out_stream is None:
        _enable_windows_binary_stdio()

    stdin_bin = in_stream if in_stream is not None else sys.stdin.buffer
    stdout_bin = out_stream if out_stream is not None else sys.stdout.buffer

    try:
        while True:
            raw_line = stdin_bin.readline()
            if not raw_line:
                break
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except json.JSONDecodeError as exc:
                send_json_rpc(make_error(None, -32700, f"Parse error: {exc}"), stdout_bin)
                continue
            if not isinstance(msg, dict):
                send_json_rpc(make_error(None, -32600, "Invalid Request"), stdout_bin)
                continue
            if msg.get("method") == "initialize":
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                cinfo = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
                info_name = str(cinfo.get("name") or "").strip()
                info_ver = str(cinfo.get("version") or "").strip()
                if info_name:
                    try:
                        lifecycle.register_client_lease(
                            Path(state_dir),
                            client_name=info_name,
                            extra={
                                "transport": "stdio",
                                "clientInfoName": info_name,
                                **({"clientInfoVersion": info_ver} if info_ver else {}),
                            },
                        )
                    except Exception:
                        pass
            resp = server.handle_request(msg)
            if resp is not None:
                send_json_rpc(resp, stdout_bin)
    finally:
        lifecycle.unregister_client_lease(Path(state_dir), os.getpid())
        lifecycle.shutdown_if_owned(keep_daemon=keep_daemon)
    return 0
