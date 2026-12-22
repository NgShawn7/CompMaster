"""Unified agent backends for the Track 5A A/B/C harness benchmark.

Everything here uses only the Python standard library:

* ``McpStdioClient`` — newline-delimited JSON-RPC 2.0 MCP stdio transport.
* ``CompMasterBackend`` — real ``python -m cm_mcp serve --transport stdio``
  with an isolated temporary ``CM_STATE_DIR`` and turbo profile.
* ``WindowsMcpBackend`` — real ``CursorTouch/Windows-MCP`` stdio server.
* ``VisionOnlyBackend`` — minimal 5-tool screen-pixel baseline driven by
  Win32 GDI32/User32 through ``ctypes`` (PowerShell screenshot fallback).
* ``MockBackend`` — deterministic offline backend for tests/mock mode.
"""

from __future__ import annotations

import abc
import base64
import collections
import ctypes
import json
import math
import os
from pathlib import Path
import queue
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import zlib

__all__ = [
    "AgentBackend",
    "CompMasterBackend",
    "McpStdioClient",
    "McpStdioError",
    "MockBackend",
    "VisionOnlyBackend",
    "WindowsMcpBackend",
    "estimate_image_tokens",
    "estimate_image_tokens_from_base64",
    "estimate_image_tokens_from_bytes",
    "find_windows_mcp_command",
    "openai_tool_schema_from_mcp",
    "parse_image_dimensions",
    "parse_mcp_tool_result",
]

ROOT_DIR = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Shared result helpers / image token estimation
# ---------------------------------------------------------------------------


def _make_tool_result(
    *,
    text: str = "",
    image_b64: Optional[str] = None,
    image_mime: Optional[str] = None,
    latency_ms: float = 0.0,
    error: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "text": str(text or ""),
        "image_b64": image_b64,
        "image_mime": image_mime if image_b64 else None,
        "latency_ms": float(latency_ms),
        "error": error,
    }


def estimate_image_tokens(width: int, height: int) -> int:
    """OpenAI high-detail tile estimate: ``85 + 170 * tiles``."""
    w = max(1, int(width))
    h = max(1, int(height))
    cols = int(math.ceil(w / 512.0))
    rows = int(math.ceil(h / 512.0))
    return 85 + 170 * cols * rows


def parse_image_dimensions(data: bytes) -> Optional[Tuple[int, int]]:
    """Parse PNG (IHDR) or JPEG (SOF) dimensions using stdlib only."""
    if not data:
        return None
    if len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        try:
            width, height = struct.unpack(">II", data[16:24])
            if width > 0 and height > 0:
                return int(width), int(height)
        except struct.error:
            pass
    if len(data) >= 4 and data[:2] == b"\xff\xd8":
        i = 2
        size = len(data)
        sof_markers = {
            0xC0,
            0xC1,
            0xC2,
            0xC3,
            0xC5,
            0xC6,
            0xC7,
            0xC9,
            0xCA,
            0xCB,
            0xCD,
            0xCE,
            0xCF,
        }
        while i + 3 < size:
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            i += 2
            if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
                continue
            if i + 1 >= size:
                break
            seg_len = int.from_bytes(data[i : i + 2], "big")
            if seg_len < 2 or i + seg_len > size:
                break
            if marker in sof_markers and seg_len >= 7:
                height = int.from_bytes(data[i + 3 : i + 5], "big")
                width = int.from_bytes(data[i + 5 : i + 7], "big")
                if width > 0 and height > 0:
                    return width, height
            i += seg_len
    return None


def estimate_image_tokens_from_bytes(data: bytes) -> int:
    if not data:
        return 0
    dims = parse_image_dimensions(data)
    if dims is not None:
        return estimate_image_tokens(dims[0], dims[1])
    # Conservative fallback when dimensions cannot be parsed.
    return max(85, len(data) // 750)


def _decode_base64_image(image_b64: str) -> bytes:
    text = str(image_b64 or "").strip()
    if text.startswith("data:"):
        comma = text.find(",")
        text = text[comma + 1 :] if comma >= 0 else ""
    if not text:
        return b""
    return base64.b64decode(text, validate=False)


def estimate_image_tokens_from_base64(image_b64: Optional[str]) -> int:
    if not image_b64:
        return 0
    try:
        raw = _decode_base64_image(str(image_b64))
    except Exception:
        return 85
    if not raw:
        return 0
    return estimate_image_tokens_from_bytes(raw)


# ---------------------------------------------------------------------------
# MCP helpers
# ---------------------------------------------------------------------------


def parse_mcp_tool_result(result: Any) -> Dict[str, Any]:
    """Extract joined text plus the first image block from MCP tools/call."""
    texts: List[str] = []
    image_b64: Optional[str] = None
    image_mime: Optional[str] = None
    image_count = 0
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            for item in content:
                if not isinstance(item, dict):
                    if isinstance(item, str):
                        texts.append(item)
                    continue
                typ = str(item.get("type") or "")
                if typ == "text":
                    texts.append(str(item.get("text") or ""))
                elif typ == "image":
                    data = item.get("data")
                    if data:
                        image_count += 1
                        if image_b64 is None:
                            image_b64 = str(data)
                            image_mime = str(
                                item.get("mimeType") or item.get("mime_type") or "image/png"
                            )
                elif typ == "resource":
                    resource = item.get("resource")
                    if isinstance(resource, dict):
                        if resource.get("text") is not None:
                            texts.append(str(resource.get("text") or ""))
                elif typ == "resource_link":
                    texts.append(
                        str(item.get("uri") or item.get("name") or "")
                    )
                elif item.get("text") is not None:
                    texts.append(str(item.get("text") or ""))
        if not texts and result.get("structuredContent") is not None:
            try:
                texts.append(
                    json.dumps(result.get("structuredContent"), ensure_ascii=False)
                )
            except Exception:
                texts.append(str(result.get("structuredContent")))
    elif isinstance(result, str):
        texts.append(result)
    elif result is not None:
        texts.append(str(result))
    text = "\n".join(t for t in texts if t)
    return {
        "text": text,
        "image_b64": image_b64,
        "image_mime": image_mime if image_b64 else None,
        "image_count": image_count,
    }


def openai_tool_schema_from_mcp(tool: Dict[str, Any]) -> Dict[str, Any]:
    name = str(tool.get("name") or "").strip()
    if not name:
        raise ValueError("MCP tool has no name")
    description = str(tool.get("description") or "").strip()
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        schema = {"type": "object", "properties": {}}
    if schema.get("type") != "object":
        schema = {"type": "object", "properties": {}}
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": schema,
        },
    }


# ---------------------------------------------------------------------------
# Abstract backend
# ---------------------------------------------------------------------------


class AgentBackend(abc.ABC):
    name: str = "backend"

    @abc.abstractmethod
    def start(self) -> "AgentBackend":
        raise NotImplementedError

    @abc.abstractmethod
    def stop(self) -> None:
        raise NotImplementedError

    @abc.abstractmethod
    def list_tools(self) -> List[Dict[str, Any]]:
        raise NotImplementedError

    @abc.abstractmethod
    def call_tool(
        self, name: str, args: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        raise NotImplementedError

    def __enter__(self) -> "AgentBackend":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.stop()
        return False


# ---------------------------------------------------------------------------
# Stdio JSON-RPC 2.0 MCP client
# ---------------------------------------------------------------------------


class McpStdioError(RuntimeError):
    """Raised for MCP stdio transport, protocol, or tool errors."""


class McpStdioClient:
    """Minimal newline-delimited JSON-RPC 2.0 MCP stdio client."""

    def __init__(
        self,
        command: List[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout_s: float = 30.0,
        client_name: str = "cm-ab-harness",
        client_version: str = "1.0.0",
    ) -> None:
        self.command = [str(part) for part in command]
        self.cwd = cwd
        self.env = env
        self.timeout_s = float(timeout_s)
        self.client_name = client_name
        self.client_version = client_version
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._stdout_q: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self._stderr_tail: "collections.deque[str]" = collections.deque(maxlen=200)
        self._stderr_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._request_lock = threading.Lock()
        self._reader_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None
        self._next_id = 0
        self.server_info: Dict[str, Any] = {}
        self.protocol_version = ""
        self._initialized = False

    # -- process / framing -------------------------------------------------

    def start(self) -> "McpStdioClient":
        if self._proc is not None and self._proc.poll() is None:
            return self
        if not self.command:
            raise McpStdioError("Empty MCP stdio command")
        creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.cwd,
                env=self.env,
                bufsize=0,
                creationflags=creationflags,
            )
        except OSError as exc:
            raise McpStdioError(f"Failed to start MCP server {self.command!r}: {exc}") from exc
        self._stdout_q = queue.Queue()
        self._stderr_tail = collections.deque(maxlen=200)
        self._reader_thread = threading.Thread(
            target=self._reader_loop, name="cm-ab-mcp-stdout", daemon=True
        )
        self._stderr_thread = threading.Thread(
            target=self._stderr_loop, name="cm-ab-mcp-stderr", daemon=True
        )
        self._reader_thread.start()
        self._stderr_thread.start()
        try:
            self.initialize()
        except Exception:
            self.stop()
            raise
        return self

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _reader_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            self._stdout_q.put(None)
            return
        try:
            for raw_line in iter(proc.stdout.readline, b""):
                if not raw_line:
                    break
                self._stdout_q.put(raw_line)
        except Exception:
            pass
        finally:
            self._stdout_q.put(None)

    def _stderr_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            for raw_line in iter(proc.stderr.readline, b""):
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip()
                with self._stderr_lock:
                    self._stderr_tail.append(line)
        except Exception:
            return

    def stderr_tail(self, max_lines: int = 20) -> List[str]:
        with self._stderr_lock:
            return list(self._stderr_tail)[-max_lines:]

    def _send_message(self, message: Dict[str, Any]) -> None:
        line = (
            json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        with self._write_lock:
            proc = self._proc
            if proc is None or proc.poll() is not None or proc.stdin is None:
                raise McpStdioError(
                    "MCP server is not running"
                    + (f" (stderr: {' | '.join(self.stderr_tail(5))})" if self.stderr_tail(5) else "")
                )
            try:
                proc.stdin.write(line)
                proc.stdin.flush()
            except Exception as exc:
                raise McpStdioError(f"Failed writing to MCP server stdin: {exc}") from exc

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send_message(msg)

    def _request(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        timeout_s: Optional[float] = None,
    ) -> Any:
        timeout = float(timeout_s if timeout_s is not None else self.timeout_s)
        with self._request_lock:
            if self._proc is None or self._proc.poll() is not None:
                raise McpStdioError("MCP server is not running")
            self._next_id += 1
            req_id = self._next_id
            self._send_message(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": method,
                    "params": params if params is not None else {},
                }
            )
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise McpStdioError(
                        f"MCP request '{method}' timed out after {timeout:.1f}s"
                    )
                try:
                    raw = self._stdout_q.get(timeout=remaining)
                except queue.Empty:
                    raise McpStdioError(
                        f"MCP request '{method}' timed out after {timeout:.1f}s"
                    )
                if raw is None:
                    tail = " | ".join(self.stderr_tail(8))
                    raise McpStdioError(
                        f"MCP server exited while waiting for '{method}'"
                        + (f" (stderr: {tail})" if tail else "")
                    )
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    message = json.loads(text)
                except json.JSONDecodeError:
                    # Ignore startup banners/log lines that are not JSON-RPC.
                    continue
                if not isinstance(message, dict):
                    continue
                if "id" in message and message.get("id") is not None:
                    msg_id = message.get("id")
                    if str(msg_id) != str(req_id):
                        continue
                    if "error" in message:
                        err = message.get("error")
                        if isinstance(err, dict):
                            detail = f"code={err.get('code')} message={err.get('message')}"
                            if err.get("data") is not None:
                                detail += f" data={err.get('data')}"
                        else:
                            detail = str(err)
                        raise McpStdioError(f"MCP error for '{method}': {detail}")
                    return message.get("result")
                # Notification / server request without matching id: ignore.

    def initialize(self) -> Dict[str, Any]:
        params = {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": self.client_name,
                "version": self.client_version,
            },
        }
        result = self._request("initialize", params, timeout_s=self.timeout_s)
        if isinstance(result, dict):
            self.server_info = result.get("serverInfo") if isinstance(result.get("serverInfo"), dict) else {}
            self.protocol_version = str(result.get("protocolVersion") or "")
        self.notify("notifications/initialized", {})
        self._initialized = True
        return result if isinstance(result, dict) else {}

    def list_tools(self, timeout_s: Optional[float] = None) -> List[Dict[str, Any]]:
        tools: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        seen_cursors = set()
        for _ in range(100):
            params: Dict[str, Any] = {} if cursor is None else {"cursor": cursor}
            result = self._request("tools/list", params, timeout_s=timeout_s)
            if not isinstance(result, dict):
                break
            batch = result.get("tools")
            if isinstance(batch, list):
                for item in batch:
                    if isinstance(item, dict):
                        tools.append(item)
            next_cursor = result.get("nextCursor")
            if not next_cursor:
                break
            cursor_str = str(next_cursor)
            if cursor_str in seen_cursors:
                break
            seen_cursors.add(cursor_str)
            cursor = cursor_str
        return tools

    def call_tool_raw(
        self,
        name: str,
        args: Optional[Dict[str, Any]] = None,
        timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        result = self._request(
            "tools/call",
            {"name": str(name), "arguments": dict(args or {})},
            timeout_s=timeout_s,
        )
        return result if isinstance(result, dict) else {}

    def call_tool(
        self,
        name: str,
        args: Optional[Dict[str, Any]] = None,
        *,
        timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            raw = self.call_tool_raw(name, args or {}, timeout_s=timeout_s)
            parsed = parse_mcp_tool_result(raw)
            is_error = bool(raw.get("isError"))
            error: Optional[str] = None
            if is_error:
                error = parsed.get("text") or "MCP tool returned an error"
            return _make_tool_result(
                text=parsed.get("text") or "",
                image_b64=parsed.get("image_b64"),
                image_mime=parsed.get("image_mime"),
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                error=error,
            )
        except Exception as exc:
            return _make_tool_result(
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                error=str(exc),
            )

    # -- shutdown ----------------------------------------------------------

    def _join_threads(self, timeout_s: float = 0.5) -> None:
        current = threading.current_thread()
        for thread in (self._reader_thread, self._stderr_thread):
            if thread is not None and thread is not current and thread.is_alive():
                try:
                    thread.join(timeout=timeout_s)
                except Exception:
                    pass

    def terminate(self) -> None:
        proc = self._proc
        self._proc = None
        self._initialized = False
        if proc is None:
            return
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except Exception:
                pass
        if proc.poll() is None:
            try:
                proc.wait(timeout=0.6)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    try:
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
        self._join_threads(0.3)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass

    def kill(self) -> None:
        proc = self._proc
        self._proc = None
        self._initialized = False
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        self._join_threads(0.2)

    def stop(self) -> None:
        self.terminate()


# ---------------------------------------------------------------------------
# CompMaster backend
# ---------------------------------------------------------------------------


class CompMasterBackend(AgentBackend):
    name = "compmaster"

    def __init__(
        self,
        *,
        command: Optional[List[str]] = None,
        timeout_s: float = 60.0,
        state_dir: Optional[str] = None,
    ) -> None:
        self._command = command
        self.timeout_s = float(timeout_s)
        self.state_dir = Path(state_dir) if state_dir else None
        self._owned_state_dir = False
        self._state_dir: Optional[Path] = None
        self._client: Optional[McpStdioClient] = None
        self._tools_cache: Optional[List[Dict[str, Any]]] = None
        self.profile_result: Optional[Dict[str, Any]] = None

    def start(self) -> "CompMasterBackend":
        if self._client is not None and self._client.is_running():
            return self
        if self.state_dir is not None:
            self._state_dir = self.state_dir
            self._state_dir.mkdir(parents=True, exist_ok=True)
            self._owned_state_dir = False
        else:
            self._state_dir = Path(tempfile.mkdtemp(prefix="cm_ab_state_"))
            self._owned_state_dir = True
        env = os.environ.copy()
        env["CM_STATE_DIR"] = str(self._state_dir)
        cmd = list(self._command) if self._command else [
            sys.executable,
            "-m",
            "cm_mcp",
            "serve",
            "--transport",
            "stdio",
            "--state-dir",
            str(self._state_dir),
        ]
        client = McpStdioClient(
            cmd,
            cwd=str(ROOT_DIR),
            env=env,
            timeout_s=self.timeout_s,
            client_name="cm-ab-harness",
        )
        self._client = client
        self._tools_cache = None
        self.profile_result = None
        try:
            client.start()
            result = client.call_tool(
                "cm_control",
                {"action": "set_profile", "mode": "turbo", "approved": True},
            )
            self.profile_result = result
            if result.get("error"):
                raise McpStdioError(
                    f"CompMaster failed to set turbo profile: {result.get('error')}"
                )
        except Exception:
            try:
                client.stop()
            except Exception:
                pass
            self._client = None
            self._cleanup_state_dir()
            raise
        return self

    def _cleanup_state_dir(self) -> None:
        if not self._owned_state_dir or self._state_dir is None:
            return
        target = self._state_dir
        for _ in range(3):
            try:
                shutil.rmtree(target, ignore_errors=False)
                break
            except Exception:
                time.sleep(0.1)

    def stop(self) -> None:
        client = self._client
        self._client = None
        self._tools_cache = None
        if client is not None:
            try:
                client.stop()
            except Exception:
                pass
        self._cleanup_state_dir()

    def list_tools(self) -> List[Dict[str, Any]]:
        client = self._client
        if client is None or not client.is_running():
            raise McpStdioError("CompMasterBackend is not started")
        if self._tools_cache is None:
            raw_tools = client.list_tools()
            self._tools_cache = [
                openai_tool_schema_from_mcp(tool) for tool in raw_tools
            ]
        return [json.loads(json.dumps(item)) for item in self._tools_cache]

    def call_tool(
        self, name: str, args: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        client = self._client
        if client is None or not client.is_running():
            return _make_tool_result(error="CompMasterBackend is not started")
        return client.call_tool(name, args or {})


# ---------------------------------------------------------------------------
# Windows-MCP backend
# ---------------------------------------------------------------------------


def find_windows_mcp_command() -> Optional[List[str]]:
    env_bin = os.environ.get("WINDOWS_MCP_BIN", "").strip()
    if env_bin:
        candidate_path = Path(env_bin)
        if candidate_path.is_file():
            return [str(candidate_path), "serve"]
        try:
            parts = [part.strip('"') for part in shlex.split(env_bin, posix=False)]
        except ValueError:
            parts = [env_bin]
        if parts:
            if len(parts) == 1:
                return [parts[0], "serve"]
            return parts
    which = shutil.which("windows-mcp")
    if which:
        return [which, "serve"]
    candidates = [
        Path(r"C:\Users\ADMIN\.local\bin\windows-mcp.exe"),
        Path.home() / ".local" / "bin" / "windows-mcp.exe",
    ]
    for candidate in candidates:
        try:
            if candidate.is_file():
                return [str(candidate), "serve"]
        except OSError:
            continue
    return None


class WindowsMcpBackend(AgentBackend):
    name = "windows_mcp"

    def __init__(
        self,
        *,
        command: Optional[List[str]] = None,
        timeout_s: float = 60.0,
    ) -> None:
        self._command = command
        self.timeout_s = float(timeout_s)
        self._client: Optional[McpStdioClient] = None
        self._tools_cache: Optional[List[Dict[str, Any]]] = None

    def start(self) -> "WindowsMcpBackend":
        if self._client is not None and self._client.is_running():
            return self
        cmd = list(self._command) if self._command else find_windows_mcp_command()
        if not cmd:
            raise McpStdioError(
                "windows-mcp executable not found; set WINDOWS_MCP_BIN or install windows-mcp"
            )
        env = os.environ.copy()
        env["ANONYMIZED_TELEMETRY"] = "false"
        client = McpStdioClient(
            cmd,
            env=env,
            timeout_s=self.timeout_s,
            client_name="cm-ab-harness",
        )
        self._client = client
        self._tools_cache = None
        try:
            client.start()
        except Exception:
            try:
                client.stop()
            except Exception:
                pass
            self._client = None
            raise
        return self

    def stop(self) -> None:
        client = self._client
        self._client = None
        self._tools_cache = None
        if client is not None:
            try:
                client.stop()
            except Exception:
                pass

    def list_tools(self) -> List[Dict[str, Any]]:
        client = self._client
        if client is None or not client.is_running():
            raise McpStdioError("WindowsMcpBackend is not started")
        if self._tools_cache is None:
            raw_tools = client.list_tools()
            self._tools_cache = [
                openai_tool_schema_from_mcp(tool) for tool in raw_tools
            ]
        return [json.loads(json.dumps(item)) for item in self._tools_cache]

    def call_tool(
        self, name: str, args: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        client = self._client
        if client is None or not client.is_running():
            return _make_tool_result(error="WindowsMcpBackend is not started")
        return client.call_tool(name, args or {})


# ---------------------------------------------------------------------------
# Vision-only backend (Win32 ctypes, pure stdlib)
# ---------------------------------------------------------------------------

_WIN32_READY = False
_user32: Any = None
_gdi32: Any = None
_INPUT: Any = None
_MOUSEINPUT: Any = None
_KEYBDINPUT: Any = None
_INPUTUNION: Any = None
_BITMAPINFOHEADER: Any = None
_ULONG_PTR: Any = None

_KEYEVENTF_EXTENDEDKEY = 0x0001
_KEYEVENTF_KEYUP = 0x0002
_KEYEVENTF_UNICODE = 0x0004
_MOUSEEVENTF_WHEEL = 0x0800
_MOUSEEVENTF_LEFTDOWN = 0x0002
_MOUSEEVENTF_LEFTUP = 0x0004
_MOUSEEVENTF_RIGHTDOWN = 0x0008
_MOUSEEVENTF_RIGHTUP = 0x0010
_MOUSEEVENTF_MIDDLEDOWN = 0x0020
_MOUSEEVENTF_MIDDLEUP = 0x0040

_VK_NAMES = {
    "ctrl": 0x11,
    "control": 0x11,
    "lctrl": 0xA2,
    "rctrl": 0xA3,
    "alt": 0x12,
    "menu": 0x12,
    "lalt": 0xA4,
    "ralt": 0xA5,
    "shift": 0x10,
    "lshift": 0xA0,
    "rshift": 0xA1,
    "win": 0x5B,
    "windows": 0x5B,
    "cmd": 0x5B,
    "super": 0x5B,
    "lwin": 0x5B,
    "rwin": 0x5C,
    "enter": 0x0D,
    "return": 0x0D,
    "tab": 0x09,
    "esc": 0x1B,
    "escape": 0x1B,
    "space": 0x20,
    "backspace": 0x08,
    "delete": 0x2E,
    "del": 0x2E,
    "insert": 0x2D,
    "ins": 0x2D,
    "home": 0x24,
    "end": 0x23,
    "pageup": 0x21,
    "pgup": 0x21,
    "pagedown": 0x22,
    "pgdn": 0x22,
    "up": 0x26,
    "down": 0x28,
    "left": 0x25,
    "right": 0x27,
    "capslock": 0x14,
    "printscreen": 0x2C,
    "pause": 0x13,
    "minus": 0xBD,
    "plus": 0xBB,
    "comma": 0xBC,
    "period": 0xBE,
    "slash": 0xBF,
    "backslash": 0xDC,
    "semicolon": 0xBA,
    "quote": 0xDE,
    "bracketleft": 0xDB,
    "bracketright": 0xDD,
    "grave": 0xC0,
}
for _i in range(1, 13):
    _VK_NAMES[f"f{_i}"] = 0x6F + _i
_EXTENDED_VKS = {
    0x21,
    0x22,
    0x23,
    0x24,
    0x25,
    0x26,
    0x27,
    0x28,
    0x2C,
    0x2D,
    0x2E,
    0x5B,
    0x5C,
    0x5D,
    0x5F,
    0x90,
}


def _init_win32() -> None:
    global _WIN32_READY, _user32, _gdi32, _INPUT, _MOUSEINPUT, _KEYBDINPUT
    global _INPUTUNION, _BITMAPINFOHEADER, _ULONG_PTR
    if _WIN32_READY:
        return
    if os.name != "nt":
        raise RuntimeError("VisionOnlyBackend Win32 input/capture requires Windows")
    from ctypes import wintypes

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    _ULONG_PTR = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", wintypes.LONG),
            ("dy", wintypes.LONG),
            ("mouseData", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", _ULONG_PTR),
        ]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", wintypes.WORD),
            ("wScan", wintypes.WORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", _ULONG_PTR),
        ]

    class INPUTUNION(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", INPUTUNION)]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    _MOUSEINPUT = MOUSEINPUT
    _KEYBDINPUT = KEYBDINPUT
    _INPUTUNION = INPUTUNION
    _INPUT = INPUT
    _BITMAPINFOHEADER = BITMAPINFOHEADER

    _user32.GetDC.argtypes = [wintypes.HWND]
    _user32.GetDC.restype = wintypes.HDC
    _user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    _user32.ReleaseDC.restype = ctypes.c_int
    _user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    _user32.GetSystemMetrics.restype = ctypes.c_int
    _user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    _user32.SetCursorPos.restype = wintypes.BOOL
    _user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
    _user32.SendInput.restype = wintypes.UINT

    _gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    _gdi32.CreateCompatibleDC.restype = wintypes.HDC
    _gdi32.CreateCompatibleBitmap.argtypes = [
        wintypes.HDC,
        ctypes.c_int,
        ctypes.c_int,
    ]
    _gdi32.CreateCompatibleBitmap.restype = wintypes.HANDLE
    _gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HANDLE]
    _gdi32.SelectObject.restype = wintypes.HANDLE
    _gdi32.BitBlt.argtypes = [
        wintypes.HDC,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HDC,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.DWORD,
    ]
    _gdi32.BitBlt.restype = wintypes.BOOL
    _gdi32.GetDIBits.argtypes = [
        wintypes.HDC,
        wintypes.HANDLE,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.POINTER(BITMAPINFOHEADER),
        wintypes.UINT,
    ]
    _gdi32.GetDIBits.restype = ctypes.c_int
    _gdi32.DeleteObject.argtypes = [wintypes.HANDLE]
    _gdi32.DeleteObject.restype = wintypes.BOOL
    _gdi32.DeleteDC.argtypes = [wintypes.HDC]
    _gdi32.DeleteDC.restype = wintypes.BOOL

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            _user32.SetProcessDPIAware()
        except Exception:
            pass
    _WIN32_READY = True


def _build_png(width: int, height: int, filtered_rgb: bytes) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(filtered_rgb, 6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def _capture_primary_screen_gdi() -> Tuple[int, int, bytes]:
    _init_win32()
    width = int(_user32.GetSystemMetrics(0))
    height = int(_user32.GetSystemMetrics(1))
    if width <= 0 or height <= 0:
        raise RuntimeError(f"Invalid primary screen size: {width}x{height}")
    src_dc = _user32.GetDC(None)
    if not src_dc:
        raise OSError("GetDC failed")
    mem_dc = None
    bitmap = None
    old_obj = None
    try:
        mem_dc = _gdi32.CreateCompatibleDC(src_dc)
        bitmap = _gdi32.CreateCompatibleBitmap(src_dc, width, height)
        if not mem_dc or not bitmap:
            raise OSError("CreateCompatibleDC/CreateCompatibleBitmap failed")
        old_obj = _gdi32.SelectObject(mem_dc, bitmap)
        if not _gdi32.BitBlt(mem_dc, 0, 0, width, height, src_dc, 0, 0, 0x00CC0020):
            raise OSError("BitBlt failed")
        if old_obj:
            _gdi32.SelectObject(mem_dc, old_obj)
            old_obj = None
        bih = _BITMAPINFOHEADER()
        bih.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bih.biWidth = width
        bih.biHeight = -height  # top-down rows
        bih.biPlanes = 1
        bih.biBitCount = 32
        bih.biCompression = 0  # BI_RGB
        bih.biSizeImage = 0
        bih.biXPelsPerMeter = 0
        bih.biYPelsPerMeter = 0
        bih.biClrUsed = 0
        bih.biClrImportant = 0
        buffer = ctypes.create_string_buffer(width * height * 4)
        lines = _gdi32.GetDIBits(
            src_dc, bitmap, 0, height, buffer, ctypes.byref(bih), 0
        )
        if lines == 0:
            raise OSError("GetDIBits failed")
        bgra = buffer.raw
        stride = width * 4
        filtered = bytearray()
        for y in range(height):
            row = bgra[y * stride : (y + 1) * stride]
            rgb = bytearray(width * 3)
            rgb[0::3] = row[2::4]
            rgb[1::3] = row[1::4]
            rgb[2::3] = row[0::4]
            filtered.append(0)
            filtered.extend(rgb)
        png = _build_png(width, height, bytes(filtered))
        return width, height, png
    finally:
        try:
            if old_obj and mem_dc:
                _gdi32.SelectObject(mem_dc, old_obj)
        except Exception:
            pass
        try:
            if bitmap:
                _gdi32.DeleteObject(bitmap)
        except Exception:
            pass
        try:
            if mem_dc:
                _gdi32.DeleteDC(mem_dc)
        except Exception:
            pass
        try:
            if src_dc:
                _user32.ReleaseDC(None, src_dc)
        except Exception:
            pass


def _capture_primary_screen_powershell() -> Tuple[int, int, bytes]:
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        raise RuntimeError("PowerShell not available for screenshot fallback")
    script = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$bmp.Save($env:CM_SHOT_PATH, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose()
$bmp.Dispose()
"""
    with tempfile.TemporaryDirectory(prefix="cm_ab_shot_") as tmp:
        out_path = Path(tmp) / "screen.png"
        env = os.environ.copy()
        env["CM_SHOT_PATH"] = str(out_path)
        creationflags = 0x08000000 if os.name == "nt" else 0
        proc = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            env=env,
            creationflags=creationflags,
        )
        if proc.returncode != 0 or not out_path.is_file():
            raise RuntimeError(
                f"PowerShell screenshot failed (rc={proc.returncode}): {(proc.stderr or '').strip()[:300]}"
            )
        data = out_path.read_bytes()
    dims = parse_image_dimensions(data)
    if dims is None:
        raise RuntimeError("PowerShell screenshot produced unreadable PNG dimensions")
    return dims[0], dims[1], data


def _capture_primary_screen() -> Tuple[int, int, bytes]:
    try:
        return _capture_primary_screen_gdi()
    except Exception as gdi_exc:
        try:
            return _capture_primary_screen_powershell()
        except Exception as ps_exc:
            raise RuntimeError(f"Screenshot failed (GDI: {gdi_exc}; PS: {ps_exc})") from ps_exc


def _send_input_structs(inputs: List[Any]) -> None:
    if not inputs:
        return
    _init_win32()
    array = (_INPUT * len(inputs))(*inputs)
    sent = _user32.SendInput(len(inputs), array, ctypes.sizeof(_INPUT))
    if sent != len(inputs):
        raise OSError(
            f"SendInput sent {sent}/{len(inputs)} events (GetLastError={ctypes.get_last_error()})"
        )


def _new_mouse_input(dx: int, dy: int, mouse_data: int, flags: int) -> Any:
    inp = _INPUT()
    inp.type = 0  # INPUT_MOUSE
    inp.u.mi.dx = dx
    inp.u.mi.dy = dy
    inp.u.mi.mouseData = int(mouse_data) & 0xFFFFFFFF
    inp.u.mi.dwFlags = flags
    inp.u.mi.time = 0
    inp.u.mi.dwExtraInfo = 0
    return inp


def _new_key_input(vk: int, scan: int, flags: int) -> Any:
    inp = _INPUT()
    inp.type = 1  # INPUT_KEYBOARD
    inp.u.ki.wVk = int(vk)
    inp.u.ki.wScan = int(scan)
    inp.u.ki.dwFlags = int(flags)
    inp.u.ki.time = 0
    inp.u.ki.dwExtraInfo = 0
    return inp


def _resolve_vk(key: Any) -> Tuple[int, bool]:
    text = str(key).strip().lower()
    if not text:
        raise ValueError("Empty key in hotkey")
    if text in _VK_NAMES:
        vk = _VK_NAMES[text]
        return vk, vk in _EXTENDED_VKS
    if len(text) == 1:
        ch = text.upper()
        if ("A" <= ch <= "Z") or ("0" <= ch <= "9"):
            return ord(ch), False
    raise ValueError(f"Unsupported key name: {key!r}")


def _click(x: int, y: int, button: str = "left", clicks: int = 1) -> None:
    _init_win32()
    button_l = str(button or "left").strip().lower()
    flags_map = {
        "left": (_MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP),
        "right": (_MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP),
        "middle": (_MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP),
    }
    if button_l not in flags_map:
        raise ValueError(f"Unsupported mouse button: {button}")
    down_flag, up_flag = flags_map[button_l]
    click_count = max(1, int(clicks))
    if not _user32.SetCursorPos(int(x), int(y)):
        raise OSError("SetCursorPos failed")
    time.sleep(0.02)
    events: List[Any] = []
    for idx in range(click_count):
        events.append(_new_mouse_input(0, 0, 0, down_flag))
        events.append(_new_mouse_input(0, 0, 0, up_flag))
        if idx + 1 < click_count:
            events.append(_new_mouse_input(0, 0, 0, down_flag))
            events.append(_new_mouse_input(0, 0, 0, up_flag))
    _send_input_structs(events)


def _type_text(text: str) -> None:
    _init_win32()
    raw = str(text or "").encode("utf-16-le")
    units = [int.from_bytes(raw[i : i + 2], "little") for i in range(0, len(raw), 2)]
    if not units:
        return
    chunk_size = 256
    for start in range(0, len(units), chunk_size):
        chunk = units[start : start + chunk_size]
        events: List[Any] = []
        for unit in chunk:
            events.append(_new_key_input(0, unit, _KEYEVENTF_UNICODE))
            events.append(_new_key_input(0, unit, _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP))
        _send_input_structs(events)


def _hotkey(keys: Any) -> None:
    _init_win32()
    if isinstance(keys, str):
        key_list = [part for part in keys.replace(" ", "").split("+") if part]
    elif isinstance(keys, (list, tuple)):
        key_list = [str(part) for part in keys if str(part).strip()]
    else:
        raise ValueError("keys must be a list of key names or a '+'-joined string")
    if not key_list:
        raise ValueError("hotkey requires at least one key")
    resolved = [_resolve_vk(key) for key in key_list]
    events: List[Any] = []
    for vk, extended in resolved:
        flags = _KEYEVENTF_EXTENDEDKEY if extended else 0
        events.append(_new_key_input(vk, 0, flags))
    for vk, extended in reversed(resolved):
        flags = _KEYEVENTF_KEYUP | (_KEYEVENTF_EXTENDEDKEY if extended else 0)
        events.append(_new_key_input(vk, 0, flags))
    _send_input_structs(events)


def _scroll(x: int, y: int, delta: int) -> None:
    _init_win32()
    if not _user32.SetCursorPos(int(x), int(y)):
        raise OSError("SetCursorPos failed")
    wheel_delta = int(delta) * 120
    inp = _new_mouse_input(0, 0, wheel_delta, _MOUSEEVENTF_WHEEL)
    _send_input_structs([inp])


class VisionOnlyBackend(AgentBackend):
    name = "vision_only"

    def __init__(self) -> None:
        self._started = False

    def start(self) -> "VisionOnlyBackend":
        self._started = True
        return self

    def stop(self) -> None:
        self._started = False

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "screenshot",
                    "description": "Capture the full primary screen as a PNG image.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "click",
                    "description": "Click at screen coordinates (x, y) with the given mouse button.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "x": {"type": "integer", "description": "Screen X coordinate."},
                            "y": {"type": "integer", "description": "Screen Y coordinate."},
                            "button": {
                                "type": "string",
                                "enum": ["left", "right", "middle"],
                                "default": "left",
                            },
                            "clicks": {"type": "integer", "minimum": 1, "default": 1},
                        },
                        "required": ["x", "y"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "type_text",
                    "description": "Type Unicode text into the currently focused control.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "text": {"type": "string", "description": "Text to type."}
                        },
                        "required": ["text"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "hotkey",
                    "description": "Press a key chord such as ['ctrl', 's'], ['enter'], or ['alt', 'f4'].",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "keys": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Key names in press order, e.g. ['ctrl', 's'].",
                            }
                        },
                        "required": ["keys"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "scroll",
                    "description": "Scroll the mouse wheel at screen coordinates (x, y). Positive delta scrolls up, negative scrolls down.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "x": {"type": "integer", "description": "Screen X coordinate."},
                            "y": {"type": "integer", "description": "Screen Y coordinate."},
                            "delta": {
                                "type": "integer",
                                "description": "Wheel notches; positive scrolls up, negative scrolls down.",
                            },
                        },
                        "required": ["x", "y", "delta"],
                    },
                },
            },
        ]

    def call_tool(
        self, name: str, args: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        params = dict(args or {})
        try:
            if name == "screenshot":
                width, height, png = _capture_primary_screen()
                result = _make_tool_result(
                    text=f"Screenshot captured ({width}x{height} PNG). The image is attached.",
                    image_b64=base64.b64encode(png).decode("ascii"),
                    image_mime="image/png",
                )
            elif name == "click":
                if "x" not in params or "y" not in params:
                    raise ValueError("click requires x and y")
                x = int(params["x"])
                y = int(params["y"])
                button = str(params.get("button", "left"))
                clicks = int(params.get("clicks", 1))
                _click(x, y, button=button, clicks=clicks)
                result = _make_tool_result(
                    text=f"Clicked {button} at ({x}, {y}) {clicks} time(s)."
                )
            elif name == "type_text":
                if "text" not in params:
                    raise ValueError("type_text requires text")
                text = str(params["text"])
                _type_text(text)
                result = _make_tool_result(text=f"Typed {len(text)} character(s).")
            elif name == "hotkey":
                if "keys" not in params:
                    raise ValueError("hotkey requires keys")
                keys = params["keys"]
                _hotkey(keys)
                pretty = "+".join(str(k) for k in keys) if isinstance(keys, (list, tuple)) else str(keys)
                result = _make_tool_result(text=f"Pressed hotkey {pretty}.")
            elif name == "scroll":
                if "x" not in params or "y" not in params or "delta" not in params:
                    raise ValueError("scroll requires x, y, and delta")
                x = int(params["x"])
                y = int(params["y"])
                delta = int(params["delta"])
                _scroll(x, y, delta)
                result = _make_tool_result(
                    text=f"Scrolled at ({x}, {y}) by delta {delta}."
                )
            else:
                result = _make_tool_result(error=f"Unknown tool: {name}")
        except Exception as exc:
            result = _make_tool_result(error=str(exc))
        result["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        return result


# ---------------------------------------------------------------------------
# Offline deterministic mock backend
# ---------------------------------------------------------------------------


class MockBackend(AgentBackend):
    """Deterministic offline backend used by ``--mode mock`` and unit tests."""

    def __init__(self, name: str = "mock") -> None:
        self.name = name
        self._started = False
        self._call_count = 0

    def start(self) -> "MockBackend":
        self._started = True
        return self

    def stop(self) -> None:
        self._started = False

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "mock_click",
                    "description": "Deterministically simulate a click.",
                    "parameters": {
                        "type": "object",
                        "properties": {"x": {"type": "integer"}, "y": {"type": "integer"}},
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "mock_type",
                    "description": "Deterministically simulate typing text.",
                    "parameters": {
                        "type": "object",
                        "properties": {"text": {"type": "string"}},
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "mock_screenshot",
                    "description": "Return a deterministic tiny PNG screenshot.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
        ]

    def call_tool(
        self, name: str, args: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        self._call_count += 1
        latency = round(12.5 + (self._call_count % 5) * 1.25, 3)
        params = dict(args or {})
        if name == "mock_screenshot":
            # 1x1 transparent PNG.
            tiny_png = (
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9Q"
                "DwADhgGAWjR9awAAAABJRU5ErkJggg=="
            )
            return _make_tool_result(
                text="Mock screenshot captured (1x1 PNG).",
                image_b64=tiny_png,
                image_mime="image/png",
                latency_ms=latency,
            )
        if name == "mock_click":
            return _make_tool_result(
                text=f"Mock clicked at ({params.get('x', 0)}, {params.get('y', 0)}).",
                latency_ms=latency,
            )
        if name == "mock_type":
            text = str(params.get("text", ""))
            return _make_tool_result(
                text=f"Mock typed {len(text)} character(s).",
                latency_ms=latency,
            )
        return _make_tool_result(
            text="",
            latency_ms=latency,
            error=f"Unknown mock tool: {name}",
        )
