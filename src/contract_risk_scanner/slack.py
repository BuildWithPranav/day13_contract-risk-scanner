from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

import httpx
import structlog

from contract_risk_scanner.config import Settings
from contract_risk_scanner.models import ContractRiskReport, TrafficLight

logger = structlog.get_logger(__name__)


class SlackIntegrationError(RuntimeError):
    """Raised when Slack API interaction fails."""


@dataclass(frozen=True)
class SlackClient:
    """Async Slack Web API client for file ingestion and report posting."""

    settings: Settings

    async def download_pdf_from_event(self, event: dict[str, Any]) -> tuple[str, bytes, str | None]:
        """Download PDF bytes referenced by a Slack Events API payload."""
        if not self.settings.slack_bot_token:
            raise SlackIntegrationError("SLACK_BOT_TOKEN is not configured")

        file_id = self._extract_file_id(event)
        if not file_id:
            raise SlackIntegrationError("No Slack file ID found in event")

        token = self.settings.slack_bot_token.get_secret_value()
        async with httpx.AsyncClient(timeout=45) as client:
            file_info = await self._api_get(client, token, "https://slack.com/api/files.info", {"file": file_id})
            file_obj = file_info.get("file") or {}
            mimetype = str(file_obj.get("mimetype") or "")
            name = str(file_obj.get("name") or f"{file_id}.pdf")
            url_private = str(file_obj.get("url_private_download") or file_obj.get("url_private") or "")
            channel = self._extract_channel(event, file_obj)

            if "pdf" not in mimetype.lower() and not name.lower().endswith(".pdf"):
                raise SlackIntegrationError(f"Slack file is not a PDF: {name} ({mimetype})")
            if not url_private:
                raise SlackIntegrationError("Slack file has no private download URL")

            response = await client.get(url_private, headers={"Authorization": f"Bearer {token}"})
            if response.status_code >= 400:
                raise SlackIntegrationError(f"Slack file download failed: HTTP {response.status_code}")
            return name, response.content, channel

    async def post_report(self, report: ContractRiskReport, report_html_url: str, channel: str | None) -> None:
        """Post a compact traffic-light result back into Slack."""
        if not self.settings.slack_bot_token:
            return
        target_channel = channel or self.settings.slack_default_channel
        if not target_channel:
            logger.warning("slack_post_skipped_no_channel", contract_id=report.metadata.contract_id)
            return

        token = self.settings.slack_bot_token.get_secret_value()
        emoji = {
            TrafficLight.green: ":large_green_circle:",
            TrafficLight.yellow: ":large_yellow_circle:",
            TrafficLight.red: ":red_circle:",
        }[report.overall_status]
        text = (
            f"{emoji} *Contract Risk Scan complete:* `{report.metadata.file_name}`\n"
            f"*Status:* {report.overall_status.value.upper()} | "
            f"*Red:* {report.red_count} | *Yellow:* {report.yellow_count} | *Green:* {report.green_count}\n"
            f"*Summary:* {report.executive_summary}\n"
            f"*Next action:* {report.recommended_next_action}\n"
            f"<{report_html_url}|Open 1-page digest>"
        )
        async with httpx.AsyncClient(timeout=20) as client:
            await self._api_post(
                client,
                token,
                "https://slack.com/api/chat.postMessage",
                {"channel": target_channel, "text": text, "mrkdwn": True},
            )

    @staticmethod
    async def _api_get(
        client: httpx.AsyncClient, token: str, url: str, params: dict[str, str]
    ) -> dict[str, Any]:
        response = await client.get(url, params=params, headers={"Authorization": f"Bearer {token}"})
        return SlackClient._validate_response(response)

    @staticmethod
    async def _api_post(
        client: httpx.AsyncClient, token: str, url: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        response = await client.post(
            url,
            json=payload,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        return SlackClient._validate_response(response)

    @staticmethod
    def _validate_response(response: httpx.Response) -> dict[str, Any]:
        if response.status_code >= 400:
            raise SlackIntegrationError(f"Slack HTTP error {response.status_code}: {response.text[:500]}")
        data = cast(dict[str, Any], response.json())
        if not data.get("ok"):
            raise SlackIntegrationError(f"Slack API error: {data.get('error', 'unknown_error')}")
        return data

    @staticmethod
    def _extract_file_id(event: dict[str, Any]) -> str | None:
        if event.get("file_id"):
            return str(event["file_id"])
        file_obj = event.get("file")
        if isinstance(file_obj, dict) and file_obj.get("id"):
            return str(file_obj["id"])
        files = event.get("files")
        if isinstance(files, list) and files and isinstance(files[0], dict):
            return str(files[0].get("id") or "") or None
        return None

    @staticmethod
    def _extract_channel(event: dict[str, Any], file_obj: dict[str, Any]) -> str | None:
        if event.get("channel_id"):
            return str(event["channel_id"])
        if event.get("channel"):
            return str(event["channel"])
        channels = file_obj.get("channels")
        if isinstance(channels, list) and channels:
            return str(channels[0])
        return None
