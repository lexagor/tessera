"""PydanticAI integration for Tessera.

Wrap a provider function with :func:`wrap_tool` and call it from a PydanticAI tool; every
invocation is authorized, bound to an ephemeral credential, and recorded by Tessera.
"""

from __future__ import annotations

from typing import Any, Callable

from tessera_verify import TesseraClient, create_client, wrap


def wrap_tool(
    client: TesseraClient,
    tool: str,
    intent: str,
    run: Callable[[dict[str, Any], Any], Any],
    *,
    authority_token: str | None = None,
):
    """Return a callable that brokers each invocation through Tessera."""
    return wrap(client, tool, intent, run, authority_token=authority_token)


def create_wrapped_tool(
    config: Any,
    tool: str,
    intent: str,
    run: Callable[[dict[str, Any], Any], Any],
    **kwargs: Any,
):
    """Create a client from ``config`` and return a wrapped tool callable."""
    return wrap_tool(create_client(config), tool, intent, run, **kwargs)


__all__ = ["wrap_tool", "create_wrapped_tool"]
