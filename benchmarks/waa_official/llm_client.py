"""Minimal stdlib OpenAI-compatible Chat Completions client for OpenCode Go.

Defaults to OpenCode Go's ``deepseek-v4.1-flash`` endpoint and sends the
``x-opencode-session`` header so prompt caching can be attributed per WAA task.
No external packages (``requests``/``openai``) are required.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_MODEL",
    "LlmClientError",
    "LlmResponse",
    "OpenCodeGoClient",
    "WaaLlmClient",
    "build_user_content",
    "extract_usage",
]

DEFAULT_BASE_URL = "https://opencode.ai/zen/go/v1"
DEFAULT_MODEL = "deepseek-v4.1-flash"

# transport(method, url, headers, body, timeout) -> (status, headers, body)
LlmTransport = Callable[[str, str, Dict[str, str], Optional[bytes], float], Tuple[int, Dict[str, str], bytes]]

_TRANSIENT_EXC = (
    urllib.error.URLError,
    ConnectionError,
    TimeoutError,
    socket.timeout,
    OSError,
)

_SSL_CONTEXT: Optional[ssl.SSLContext] = None


def _build_ssl_context() -> ssl.SSLContext:
    """Mirror ``cm_mcp/updater.py`` Windows CA fallback with verification on."""
    ctx = ssl.create_default_context()
    try:
        if int(ctx.cert_store_stats().get("x509_ca", 0) or 0) > 0:
            return ctx
    except Exception:
        pass
    candidates: List[str] = []
    env_file = os.environ.get("SSL_CERT_FILE")
    if env_file:
        candidates.append(env_file)
    candidates.extend(
        [
            r"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt",
            r"C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt",
            r"C:\msys64\etc\ssl\certs\ca-bundle.crt",
            r"C:\msys64\ucrt64\etc\ssl\certs\ca-bundle.crt",
            r"C:\msys64\ucrt64\etc\pki\ca-trust\extracted\pem\tls-ca-bundle.pem",
        ]
    )
    for candidate in candidates:
        try:
            if candidate and Path(candidate).is_file():
                ctx.load_verify_locations(cafile=candidate)
                if int(ctx.cert_store_stats().get("x509_ca", 0) or 0) > 0:
                    break
        except Exception:
            continue
    return ctx


def _ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        _SSL_CONTEXT = _build_ssl_context()
    return _SSL_CONTEXT


def _urllib_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    timeout: float,
) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ssl_context()))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return int(resp.status), hdrs, raw
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read()
        except Exception:
            pass
        hdrs = {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()}
        return int(exc.code), hdrs, raw


class LlmClientError(RuntimeError):
    """Raised when the LLM endpoint fails after retries or returns invalid data."""

    def __init__(self, message: str, *, status: Optional[int] = None, body: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.body = body


@dataclass
class LlmResponse:
    content: str = ""
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    usage: Dict[str, int] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    finish_reason: str = ""
    raw: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "content": self.content,
            "tool_calls": self.tool_calls,
            "usage": self.usage,
            "elapsed_ms": self.elapsed_ms,
            "finish_reason": self.finish_reason,
        }


def extract_usage(raw: Any) -> Dict[str, int]:
    """Extract normalized usage metrics from an OpenAI-compatible response."""
    usage = raw.get("usage") if isinstance(raw, dict) else None
    if not isinstance(usage, dict):
        usage = {}

    def _as_int(value: Any) -> int:
        if isinstance(value, bool):
            return 0
        try:
            return max(0, int(value or 0))
        except (TypeError, ValueError):
            return 0

    prompt_tokens = _as_int(usage.get("prompt_tokens", usage.get("input_tokens")))
    completion_tokens = _as_int(usage.get("completion_tokens", usage.get("output_tokens")))

    details = usage.get("prompt_tokens_details")
    if not isinstance(details, dict):
        details = {}
    cached_tokens = _as_int(
        details.get(
            "cached_tokens",
            usage.get(
                "cached_tokens",
                usage.get("prompt_cache_hit_tokens", usage.get("cache_read_input_tokens", 0)),
            ),
        )
    )
    image_tokens = _as_int(
        details.get("image_tokens", usage.get("image_tokens", usage.get("input_image_tokens", 0)))
    )
    total_tokens = _as_int(usage.get("total_tokens"))
    if total_tokens <= 0:
        total_tokens = prompt_tokens + completion_tokens

    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "cached_tokens": cached_tokens,
        "image_tokens": image_tokens,
        "total_tokens": total_tokens,
    }


def build_user_content(
    text: str,
    image_base64: Optional[str] = None,
    image_mime: str = "image/png",
) -> Any:
    """Build string content or multimodal OpenAI ``image_url`` data-URI content."""
    if not image_base64:
        return text
    b64 = str(image_base64).strip()
    if not b64:
        return text
    if b64.startswith("data:"):
        url = b64
    else:
        url = f"data:{image_mime};base64,{b64}"
    return [
        {"type": "text", "text": str(text)},
        {"type": "image_url", "image_url": {"url": url}},
    ]


def _content_to_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, dict):
                if item.get("type") == "text" or "text" in item:
                    parts.append(str(item.get("text") or ""))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(p for p in parts if p)
    return str(content)


class WaaLlmClient:
    """OpenAI-compatible Chat Completions client tailored for OpenCode Go."""

    def __init__(
        self,
        *,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_s: float = 120.0,
        max_retries: int = 8,
        retry_backoff_s: float = 1.0,
        transport: Optional[LlmTransport] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        resolved_base = (
            base_url
            or os.environ.get("WAA_LLM_BASE_URL")
            or DEFAULT_BASE_URL
        ).strip()
        if not resolved_base:
            resolved_base = DEFAULT_BASE_URL
        self.base_url = resolved_base.rstrip("/")
        self.model = (
            model
            or os.environ.get("WAA_LLM_MODEL")
            or DEFAULT_MODEL
        ).strip() or DEFAULT_MODEL
        key = api_key
        if not key:
            key = (
                os.environ.get("WAA_LLM_API_KEY")
                or os.environ.get("OPENCODE_API_KEY")
                or os.environ.get("OPENAI_API_KEY")
                or ""
            )
        self.api_key = str(key or "").strip()
        self.timeout_s = float(timeout_s)
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff_s = max(0.0, float(retry_backoff_s))
        self._transport: LlmTransport = transport or _urllib_transport
        self._sleep = sleep_fn or time.sleep

    @property
    def endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def _headers(self, session_id: Optional[str]) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "compmaster-waa-agent/3.0.1",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if session_id:
            headers["x-opencode-session"] = str(session_id)
        return headers

    def chat(
        self,
        messages: List[Dict[str, Any]],
        *,
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: float = 0.0,
        max_tokens: Optional[int] = None,
        session_id: Optional[str] = None,
        extra_body: Optional[Dict[str, Any]] = None,
    ) -> LlmResponse:
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": float(temperature),
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
        if max_tokens is not None:
            payload["max_tokens"] = int(max_tokens)
        if extra_body:
            for k, v in extra_body.items():
                payload[k] = v

        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = self._headers(session_id)
        attempts = self.max_retries + 1
        t0 = time.perf_counter()
        last_error: Optional[BaseException] = None
        last_status: Optional[int] = None
        last_body: Any = None

        for attempt in range(attempts):
            try:
                status, _resp_headers, raw = self._transport("POST", self.endpoint, headers, body, self.timeout_s)
            except _TRANSIENT_EXC as exc:
                last_error = exc
                if attempt + 1 < attempts:
                    self._sleep(min(8.0, self.retry_backoff_s * (2 ** attempt)))
                    continue
                raise LlmClientError(f"LLM transport failed: {exc}") from exc

            if status == 429 or status >= 500:
                try:
                    parsed_err: Any = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    parsed_err = raw.decode("utf-8", errors="replace")
                last_status = int(status)
                last_body = parsed_err
                last_error = LlmClientError(
                    f"LLM HTTP {status}: {parsed_err}",
                    status=int(status),
                    body=parsed_err,
                )
                if attempt + 1 < attempts:
                    self._sleep(min(8.0, self.retry_backoff_s * (2 ** attempt)))
                    continue
                raise last_error

            text_body = raw.decode("utf-8", errors="replace") if raw else ""
            if status >= 400:
                try:
                    parsed_err = json.loads(text_body) if text_body else {}
                except Exception:
                    parsed_err = text_body
                raise LlmClientError(
                    f"LLM HTTP {status}: {parsed_err}",
                    status=int(status),
                    body=parsed_err,
                )

            try:
                data = json.loads(text_body) if text_body else {}
            except Exception as exc:
                raise LlmClientError(f"LLM returned invalid JSON: {exc}", status=int(status), body=text_body) from exc

            if not isinstance(data, dict):
                raise LlmClientError("LLM response is not a JSON object", status=int(status), body=data)

            choices = data.get("choices")
            if not isinstance(choices, list) or not choices:
                # Preserve provider error payload if present.
                err_info = data.get("error") if isinstance(data.get("error"), dict) else data
                raise LlmClientError(f"LLM response missing choices: {err_info}", status=int(status), body=data)

            choice0 = choices[0] if isinstance(choices[0], dict) else {}
            message = choice0.get("message") if isinstance(choice0.get("message"), dict) else {}
            content = _content_to_text(message.get("content"))
            raw_tool_calls = message.get("tool_calls")
            tool_calls: List[Dict[str, Any]] = []
            if isinstance(raw_tool_calls, list):
                for idx, call in enumerate(raw_tool_calls):
                    if not isinstance(call, dict):
                        continue
                    fn = call.get("function") if isinstance(call.get("function"), dict) else {}
                    name = str(fn.get("name") or call.get("name") or "")
                    arguments = fn.get("arguments", call.get("arguments", "{}"))
                    if isinstance(arguments, dict):
                        arguments = json.dumps(arguments, ensure_ascii=False)
                    tool_calls.append(
                        {
                            "id": str(call.get("id") or f"call_{idx}"),
                            "type": str(call.get("type") or "function"),
                            "function": {
                                "name": name,
                                "arguments": str(arguments if arguments is not None else "{}"),
                            },
                        }
                    )

            usage = extract_usage(data)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return LlmResponse(
                content=content,
                tool_calls=tool_calls,
                usage=usage,
                elapsed_ms=elapsed_ms,
                finish_reason=str(choice0.get("finish_reason") or ""),
                raw=data,
            )

        raise LlmClientError(
            f"LLM request failed after {attempts} attempts: {last_error}",
            status=last_status,
            body=last_body,
        )


# Explicit alias for callers that prefer the provider-specific name.
OpenCodeGoClient = WaaLlmClient
