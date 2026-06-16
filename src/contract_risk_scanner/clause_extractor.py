from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from contract_risk_scanner.models import Clause, ExtractedPage

_HEADING_PATTERN = re.compile(
    r"(?im)^(?:\s*)((?:\d{1,2}(?:\.\d{1,2})*\.?|[A-Z]\.|ARTICLE\s+[IVXLC]+|SECTION\s+\d+)\s+"
    r"[A-Z][A-Z0-9 ,/&()\-]{2,80})\s*$"
)

_SENTENCE_SPLIT_PATTERN = re.compile(r"(?<=[.;:])\s+(?=(?:[A-Z]|\d+\.))")


@dataclass(frozen=True)
class ClauseExtractor:
    """Split extracted page text into stable clause candidates."""

    min_clause_chars: int = 220
    max_clause_chars: int = 2800

    def extract(self, pages: list[ExtractedPage]) -> list[Clause]:
        """Extract clauses by headings first, then fall back to semantic-sized text windows."""
        clauses = self._extract_by_headings(pages)
        if len(clauses) >= 3:
            return clauses
        return self._extract_by_windows(pages)

    def _extract_by_headings(self, pages: list[ExtractedPage]) -> list[Clause]:
        clauses: list[Clause] = []
        for page in pages:
            matches = list(_HEADING_PATTERN.finditer(page.text))
            if not matches:
                continue
            for idx, match in enumerate(matches):
                start = match.start()
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(page.text)
                raw = page.text[start:end].strip()
                if len(raw) < self.min_clause_chars:
                    continue
                title = self._clean_title(match.group(1))
                clauses.extend(self._split_oversized(title, raw, page.page_number, page.page_number))
        return self._dedupe(clauses)

    def _extract_by_windows(self, pages: list[ExtractedPage]) -> list[Clause]:
        clauses: list[Clause] = []
        for page in pages:
            sentences = [s.strip() for s in _SENTENCE_SPLIT_PATTERN.split(page.text) if s.strip()]
            buffer: list[str] = []
            current_len = 0
            index = 1
            for sentence in sentences:
                buffer.append(sentence)
                current_len += len(sentence) + 1
                if current_len >= self.max_clause_chars:
                    text = " ".join(buffer).strip()
                    clauses.append(
                        self._make_clause(
                            title=f"Page {page.page_number} Clause Window {index}",
                            text=text,
                            page_start=page.page_number,
                            page_end=page.page_number,
                        )
                    )
                    index += 1
                    buffer = []
                    current_len = 0
            if buffer and current_len >= self.min_clause_chars:
                text = " ".join(buffer).strip()
                clauses.append(
                    self._make_clause(
                        title=f"Page {page.page_number} Clause Window {index}",
                        text=text,
                        page_start=page.page_number,
                        page_end=page.page_number,
                    )
                )
        return self._dedupe(clauses)

    def _split_oversized(
        self, title: str, text: str, page_start: int, page_end: int
    ) -> list[Clause]:
        if len(text) <= self.max_clause_chars:
            return [self._make_clause(title, text, page_start, page_end)]

        sentences = [s.strip() for s in _SENTENCE_SPLIT_PATTERN.split(text) if s.strip()]
        chunks: list[Clause] = []
        buffer: list[str] = []
        current_len = 0
        part = 1
        for sentence in sentences:
            buffer.append(sentence)
            current_len += len(sentence) + 1
            if current_len >= self.max_clause_chars:
                chunks.append(
                    self._make_clause(f"{title} Part {part}", " ".join(buffer), page_start, page_end)
                )
                part += 1
                buffer = []
                current_len = 0
        if buffer and current_len >= self.min_clause_chars:
            chunks.append(self._make_clause(f"{title} Part {part}", " ".join(buffer), page_start, page_end))
        return chunks

    @staticmethod
    def _clean_title(title: str) -> str:
        return re.sub(r"\s+", " ", title).strip(" .")

    @staticmethod
    def _make_clause(title: str, text: str, page_start: int, page_end: int) -> Clause:
        normalized = re.sub(r"\s+", " ", text).strip()
        digest = hashlib.sha256(f"{page_start}:{title}:{normalized[:400]}".encode()).hexdigest()[:12]
        return Clause(id=f"clause_{digest}", title=title, text=normalized, page_start=page_start, page_end=page_end)

    @staticmethod
    def _dedupe(clauses: list[Clause]) -> list[Clause]:
        seen: set[str] = set()
        unique: list[Clause] = []
        for clause in clauses:
            if clause.id not in seen:
                unique.append(clause)
                seen.add(clause.id)
        return unique
