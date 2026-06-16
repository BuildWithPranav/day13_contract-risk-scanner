from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

from fastapi import Header, HTTPException, Query, Request, status

from contract_risk_scanner.config import Settings


@dataclass(frozen=True)
class ApiTokenGuard:
    """Bearer-token guard for non-Slack API routes."""

    settings: Settings

    async def require_token(self, authorization: str | None = Header(default=None)) -> None:
        """Validate Authorization: Bearer token."""
        expected = self.settings.api_token.get_secret_value()
        if not expected:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="API_TOKEN missing")
        if authorization != f"Bearer {expected}":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API token")


@dataclass(frozen=True)
class ReportUrlSigner:
    """Create and verify short-lived signed report URLs."""

    settings: Settings

    def signed_urls(self, contract_id: str) -> dict[str, str]:
        """Return signed report URLs for JSON, HTML, and Markdown artifacts."""
        expires = int(time.time()) + self.settings.report_url_ttl_seconds
        base = self.settings.public_base_url.rstrip("/")
        return {
            "json": self._signed_url(base, contract_id, "report.json", expires),
            "html": self._signed_url(base, contract_id, "report.html", expires),
            "markdown": self._signed_url(base, contract_id, "report.md", expires),
        }

    async def verify_report_url(
        self,
        contract_id: str,
        filename: str,
        expires: int = Query(...),
        sig: str = Query(...),
    ) -> None:
        """FastAPI dependency for signed report URLs."""
        if expires < int(time.time()):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Report URL expired")
        expected = self._signature(contract_id, filename, expires)
        if not hmac.compare_digest(expected, sig):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid report signature")

    def _signed_url(self, base: str, contract_id: str, filename: str, expires: int) -> str:
        signature = self._signature(contract_id, filename, expires)
        return f"{base}/api/v1/reports/{contract_id}/{filename}?expires={expires}&sig={signature}"

    def _signature(self, contract_id: str, filename: str, expires: int) -> str:
        message = f"{contract_id}:{filename}:{expires}".encode()
        key = self.settings.api_token.get_secret_value().encode()
        return hmac.new(key, message, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class SlackSignatureVerifier:
    """Verify Slack Events API signatures."""

    settings: Settings
    max_skew_seconds: int = 60 * 5

    async def verify(self, request: Request, raw_body: bytes) -> None:
        """Raise 401 if Slack signature is invalid or not configured."""
        if not self.settings.slack_signing_secret:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Slack signing secret not configured")

        timestamp = request.headers.get("X-Slack-Request-Timestamp")
        signature = request.headers.get("X-Slack-Signature")
        if not timestamp or not signature:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Slack signature")

        try:
            ts_int = int(timestamp)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Slack timestamp") from exc

        if abs(time.time() - ts_int) > self.max_skew_seconds:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Stale Slack request")

        base = b"v0:" + timestamp.encode() + b":" + raw_body
        expected = "v0=" + hmac.new(
            self.settings.slack_signing_secret.get_secret_value().encode(),
            base,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Slack signature")
