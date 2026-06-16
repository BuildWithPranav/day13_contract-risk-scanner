from __future__ import annotations

import asyncio
import io
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiofiles
import structlog
from google.oauth2 import service_account
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload

from contract_risk_scanner.config import Settings

logger = structlog.get_logger(__name__)


class GoogleDriveIntegrationError(RuntimeError):
    """Raised when Google Drive ingestion fails."""


@dataclass(frozen=True)
class DriveFile:
    """Google Drive file metadata needed for ingestion."""

    file_id: str
    name: str
    modified_time: str


@dataclass
class GoogleDriveClient:
    """Async wrapper around Google Drive's synchronous Python SDK."""

    settings: Settings

    def __post_init__(self) -> None:
        self._scopes = ["https://www.googleapis.com/auth/drive.readonly"]

    async def list_new_pdfs(self) -> list[DriveFile]:
        """List PDF files in the configured folder that have not been processed."""
        if not self.settings.google_service_account_json or not self.settings.google_drive_folder_id:
            raise GoogleDriveIntegrationError("Google Drive env vars are not configured")
        seen = await self._load_seen()
        files = await asyncio.to_thread(self._list_pdfs_sync)
        return [file for file in files if file.file_id not in seen]

    async def download_pdf(self, file_id: str) -> bytes:
        """Download PDF bytes by file ID without blocking the event loop."""
        return await asyncio.to_thread(self._download_pdf_sync, file_id)

    async def mark_seen(self, file_id: str) -> None:
        """Persist file ID as processed."""
        seen = await self._load_seen()
        seen.add(file_id)
        path = self._seen_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        async with aiofiles.open(path, "w", encoding="utf-8") as handle:
            await handle.write(json.dumps(sorted(seen), indent=2))

    async def _load_seen(self) -> set[str]:
        path = self._seen_path()
        if not path.exists():
            return set()
        async with aiofiles.open(path, encoding="utf-8") as handle:
            raw = await handle.read()
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            logger.warning("drive_seen_state_corrupt", path=str(path))
            return set()
        if not isinstance(loaded, list):
            return set()
        return {str(item) for item in loaded}

    def _seen_path(self) -> Path:
        return self.settings.storage_dir / "drive_seen.json"

    def _service(self) -> Any:
        if not self.settings.google_service_account_json:
            raise GoogleDriveIntegrationError("GOOGLE_SERVICE_ACCOUNT_JSON missing")
        credentials = service_account.Credentials.from_service_account_file(  # type: ignore[no-untyped-call]
            str(self.settings.google_service_account_json), scopes=self._scopes
        )
        return build("drive", "v3", credentials=credentials, cache_discovery=False)

    def _list_pdfs_sync(self) -> list[DriveFile]:
        folder_id = self.settings.google_drive_folder_id
        if not folder_id:
            raise GoogleDriveIntegrationError("GOOGLE_DRIVE_FOLDER_ID missing")
        service = self._service()
        query = (
            f"'{folder_id}' in parents and trashed=false and "
            "mimeType='application/pdf'"
        )
        result = (
            service.files()
            .list(
                q=query,
                fields="files(id,name,modifiedTime)",
                orderBy="modifiedTime desc",
                pageSize=25,
                supportsAllDrives=True,
                includeItemsFromAllDrives=True,
            )
            .execute()
        )
        files = result.get("files", [])
        return [
            DriveFile(file_id=str(item["id"]), name=str(item["name"]), modified_time=str(item["modifiedTime"]))
            for item in files
        ]

    def _download_pdf_sync(self, file_id: str) -> bytes:
        service = self._service()
        request = service.files().get_media(fileId=file_id, supportsAllDrives=True)
        buffer = io.BytesIO()
        downloader = MediaIoBaseDownload(buffer, request)
        done = False
        while not done:
            _status, done = downloader.next_chunk()
        return buffer.getvalue()
