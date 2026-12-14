#!/usr/bin/env python3
"""
benchmarks/ds_workhorse.py
Lightweight DeepSeek-Flash code generator workhorse (pure Python stdlib).
Reads DEEPSEEK_API_KEY from environment variable only (never stored or printed).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

API_URL = "https://api.deepseek.com/chat/completions"


def _build_ssl_context() -> ssl.SSLContext:
    paths = ssl.get_default_verify_paths()
    if paths.cafile and Path(paths.cafile).exists():
        return ssl.create_default_context()
    for cand in (
        os.environ.get("SSL_CERT_FILE", ""),
        r"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt",
        r"C:\msys64\usr\ssl\certs\ca-bundle.crt",
    ):
        if cand and Path(cand).exists():
            return ssl.create_default_context(cafile=cand)
    return ssl.create_default_context()


_SSL_CTX = _build_ssl_context()


def _strip_fences(text: str) -> str:
    s = text.strip()
    m = re.match(r"^```[a-zA-Z0-9_-]*\s*\n(.*)\n```\s*$", s, flags=re.DOTALL)
    if m:
        return m.group(1).rstrip() + "\n"
    if s.startswith("```"):
        lines = s.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).rstrip() + "\n"
    return s + ("\n" if not s.endswith("\n") else "")


def _call_deepseek(
    api_key: str,
    model: str,
    messages: list[dict],
    max_tokens: int = 16384,
    timeout: int = 180,
    thinking_enabled: bool = False,
) -> tuple[str, dict, str]:
    body_obj: dict = {
        "model": model,
        "messages": messages,
        "temperature": 0.0,
        "max_tokens": max_tokens,
    }
    if not thinking_enabled:
        body_obj["thinking"] = {"type": "disabled"}
    payload = json.dumps(body_obj).encode("utf-8")

    last_err: Exception | None = None
    for attempt in range(4):
        req = urllib.request.Request(
            API_URL,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                choice = body["choices"][0]
                msg = choice["message"]
                content = msg.get("content") or ""
                usage = body.get("usage") or {}
                finish_reason = str(choice.get("finish_reason") or "")
                return content, usage, finish_reason
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:400]
            except Exception:
                pass
            last_err = RuntimeError(f"HTTP {exc.code}: {err_body}")
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(2.0 ** (attempt + 1))
                continue
            raise last_err
        except Exception as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(2.0 ** (attempt + 1))
                continue
            raise
    assert last_err is not None
    raise last_err


def _read_spec(spec_arg: str) -> str:
    p = Path(spec_arg)
    if p.exists() and p.is_file():
        return p.read_text(encoding="utf-8")
    return spec_arg


def _build_context_block(context_arg: str | None) -> str:
    if not context_arg:
        return ""
    parts: list[str] = []
    for raw in context_arg.split(","):
        item = raw.strip()
        if not item:
            continue
        p = Path(item)
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if len(text) > 18000:
            text = text[:18000] + "\n# ... [truncated] ...\n"
        parts.append(f"--- FILE: {item} ---\n{text}\n")
    return "\n".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser(description="DeepSeek-Flash code generation workhorse")
    ap.add_argument("--spec", required=True, help="Specification text or path to spec file")
    ap.add_argument("--out", required=True, help="Target output file path")
    ap.add_argument("--context", default=None, help="Comma-separated reference file paths")
    ap.add_argument("--model", default="deepseek-flash", help="DeepSeek model ID")
    ap.add_argument("--max-tokens", type=int, default=16384)
    ap.add_argument("--min-bytes", type=int, default=100)
    ap.add_argument("--thinking", action="store_true", help="Enable model reasoning mode")
    ap.add_argument("--check-py", action="store_true", help="Run py_compile and auto-retry once on error")
    ap.add_argument("--check-json", action="store_true", help="Validate JSON and auto-retry once on error")
    args = ap.parse_args()

    api_key = os.environ.get("DEEPSEEK_API_KEY", "").strip()
    if not api_key:
        print("Error: DEEPSEEK_API_KEY environment variable is not set.", file=sys.stderr)
        return 2

    spec_text = _read_spec(args.spec)
    ctx_block = _build_context_block(args.context)

    sys_msg = (
        "You are an expert Python 3.12 software engineer. "
        "Output ONLY the complete, runnable raw file contents for the requested target file. "
        "Do NOT include explanations, commentary, or markdown prose outside a single optional code block. "
        "Use pure Python 3.12 standard library only (zero third-party pip packages)."
    )
    user_parts = [f"Target file: {args.out}\n\nSpecification:\n{spec_text}"]
    if ctx_block:
        user_parts.append(f"\nReference context files from repo:\n{ctx_block}")

    messages = [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": "\n".join(user_parts)},
    ]

    raw_content, usage, finish_reason = _call_deepseek(
        api_key, args.model, messages, max_tokens=args.max_tokens, thinking_enabled=args.thinking
    )
    code = _strip_fences(raw_content)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(code, encoding="utf-8")

    # Optional validation & single auto-retry
    err_msg: str | None = None
    if len(code.strip()) < args.min_bytes:
        err_msg = (
            f"Generated content was empty or too short ({len(code.strip())} chars, finish_reason={finish_reason}). "
            "Output concise, complete code immediately without excessive reasoning."
        )
    elif finish_reason == "length":
        err_msg = "Output was truncated (finish_reason=length). Keep code concise and complete."
    elif args.check_py:
        proc = subprocess.run(
            [sys.executable, "-m", "py_compile", str(out_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if proc.returncode != 0:
            err_msg = f"py_compile failed:\n{proc.stderr or proc.stdout}"
    elif args.check_json:
        try:
            json.loads(code)
        except Exception as exc:
            err_msg = f"JSON validation failed: {exc}"

    if err_msg:
        print(f"[ds_workhorse] Validation failed on first pass ({err_msg}); retrying once...", file=sys.stderr)
        retry_messages = [
            *messages,
            {"role": "assistant", "content": raw_content},
            {
                "role": "user",
                "content": (
                    f"The generated output failed validation:\n{err_msg}\n\n"
                    "Fix the issue and return ONLY the complete corrected file contents."
                ),
            },
        ]
        raw_content2, usage2, finish_reason2 = _call_deepseek(
            api_key, args.model, retry_messages, max_tokens=args.max_tokens, thinking_enabled=args.thinking
        )
        code = _strip_fences(raw_content2)
        out_path.write_text(code, encoding="utf-8")
        for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
            usage[k] = int(usage.get(k, 0)) + int(usage2.get(k, 0))

        if len(code.strip()) < args.min_bytes or finish_reason2 == "length":
            print(f"[ds_workhorse] Retry still incomplete (len={len(code.strip())}, finish={finish_reason2})", file=sys.stderr)
            return 3
        if args.check_py:
            proc2 = subprocess.run(
                [sys.executable, "-m", "py_compile", str(out_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            if proc2.returncode != 0:
                print(f"[ds_workhorse] Retry py_compile failed:\n{proc2.stderr or proc2.stdout}", file=sys.stderr)
                return 3
        elif args.check_json:
            json.loads(code)

    print(
        json.dumps(
            {
                "ok": True,
                "out": str(out_path),
                "bytes": len(code.encode("utf-8")),
                "model": args.model,
                "usage": {
                    "prompt_tokens": usage.get("prompt_tokens", 0),
                    "completion_tokens": usage.get("completion_tokens", 0),
                    "total_tokens": usage.get("total_tokens", 0),
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
