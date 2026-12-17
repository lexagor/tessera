"""Typed SDK errors."""

from __future__ import annotations

from typing import Any


class TesseraError(Exception):
    """Base class for Tessera SDK failures."""


class TesseraTransportError(TesseraError):
    """The broker could not be reached or the connection failed."""


class TesseraHTTPError(TesseraError):
    """The broker returned a non-success HTTP response."""

    def __init__(self, message: str, status_code: int, body: Any) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body


class ApprovalRequiredError(TesseraError):
    """Policy requires a human decision before the action can execute."""

    def __init__(self, approval: dict[str, Any]) -> None:
        action_id = approval.get("actionId", "unknown")
        expires_at = approval.get("expiresAt", "unknown")
        super().__init__(f"approval required for action {action_id} until {expires_at}")
        self.approval = approval
