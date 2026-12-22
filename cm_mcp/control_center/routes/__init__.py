"""HTTP route dispatch for the Control Center package."""

from __future__ import annotations

from typing import Any

from . import apps, clients, policy, skills, state, system, updates


def dispatch_get(handler: Any, parsed_url: Any, path: str) -> bool:
    for module in (state, skills, apps, system, updates):
        if module.handle_get(handler, path, parsed_url):
            return True
    return False


def dispatch_post(handler: Any, path: str, body: Any, audit: Any) -> bool:
    for module in (state, policy, system, apps, skills, clients, updates):
        if module.handle_post(handler, path, body, audit):
            return True
    return False
