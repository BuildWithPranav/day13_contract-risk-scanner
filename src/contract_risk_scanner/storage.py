from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import aiofiles

from contract_risk_scanner.config import Settings

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class LocalStorage:
    """Async local filesystem storage for raw uploads."""

    settings: Settings

    async def save_pdf(self, contract_id: str, original_name: str, data: bytes) -> Path:
        """Persist uploaded PDF bytes under the contract ID."""
        safe_name = self.safe_filename(original_name)
        target_dir = self.settings.upload_dir / contract_id
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / safe_name
        async with aiofiles.open(path, "wb") as handle:
            await handle.write(data)
        return path

    @staticmethod
    def safe_filename(name: str) -> str:
        """Return path-safe file name preserving PDF extension."""
        cleaned = _SAFE_NAME.sub("_", Path(name).name).strip("._") or "contract.pdf"
        if not cleaned.lower().endswith(".pdf"):
            cleaned += ".pdf"
        return cleaned
