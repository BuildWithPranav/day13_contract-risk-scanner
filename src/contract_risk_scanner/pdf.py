from __future__ import annotations

import asyncio
from dataclasses import dataclass

import fitz

from contract_risk_scanner.models import ExtractedPage


class PdfExtractionError(RuntimeError):
    """Raised when a PDF cannot be parsed."""


@dataclass(frozen=True)
class PdfTextExtractor:
    """Extract page text from PDF bytes using PyMuPDF off the event loop."""

    min_text_chars: int = 50

    async def extract_pages(self, pdf_bytes: bytes) -> list[ExtractedPage]:
        """Extract text from each page without blocking the FastAPI event loop."""
        return await asyncio.to_thread(self._extract_pages_sync, pdf_bytes)

    def _extract_pages_sync(self, pdf_bytes: bytes) -> list[ExtractedPage]:
        try:
            with fitz.open(stream=pdf_bytes, filetype="pdf") as document:
                pages = [
                    ExtractedPage(page_number=index + 1, text=page.get_text("text").strip())
                    for index, page in enumerate(document)
                ]
        except Exception as exc:  # PyMuPDF exposes many exception types depending on corruption.
            raise PdfExtractionError(f"Could not parse PDF: {exc}") from exc

        total_chars = sum(len(page.text) for page in pages)
        if not pages:
            raise PdfExtractionError("PDF has no pages.")
        if total_chars < self.min_text_chars:
            raise PdfExtractionError(
                "PDF contains too little extractable text. Run OCR first, then resubmit."
            )
        return pages
