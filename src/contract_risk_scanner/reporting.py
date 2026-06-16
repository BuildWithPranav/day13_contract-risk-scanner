from __future__ import annotations

import html
import json
from dataclasses import dataclass
from pathlib import Path

import aiofiles

from contract_risk_scanner.config import Settings
from contract_risk_scanner.models import ClauseRisk, ContractRiskReport, TrafficLight

_STATUS_LABEL = {
    TrafficLight.green: "GREEN — safe to proceed through normal approval",
    TrafficLight.yellow: "YELLOW — proceed with caution",
    TrafficLight.red: "RED — do not sign without changes",
}


@dataclass(frozen=True)
class ReportPaths:
    """Filesystem paths for persisted report artifacts."""

    json_path: Path
    html_path: Path
    markdown_path: Path


@dataclass(frozen=True)
class ReportWriter:
    """Persist contract reports as JSON, Markdown, and standalone HTML."""

    settings: Settings

    async def write(self, report: ContractRiskReport) -> ReportPaths:
        """Write report artifacts asynchronously."""
        base = self.settings.report_dir / report.metadata.contract_id
        base.mkdir(parents=True, exist_ok=True)
        json_path = base / "report.json"
        html_path = base / "report.html"
        markdown_path = base / "report.md"

        async with aiofiles.open(json_path, "w", encoding="utf-8") as handle:
            await handle.write(report.model_dump_json(indent=2))
        async with aiofiles.open(markdown_path, "w", encoding="utf-8") as handle:
            await handle.write(self.to_markdown(report))
        async with aiofiles.open(html_path, "w", encoding="utf-8") as handle:
            await handle.write(self.to_html(report))
        return ReportPaths(json_path=json_path, html_path=html_path, markdown_path=markdown_path)

    def urls_for(self, contract_id: str) -> dict[str, str]:
        """Return public URLs for generated artifacts."""
        base = self.settings.public_base_url.rstrip("/")
        return {
            "json": f"{base}/api/v1/reports/{contract_id}/report.json",
            "html": f"{base}/api/v1/reports/{contract_id}/report.html",
            "markdown": f"{base}/api/v1/reports/{contract_id}/report.md",
        }

    @staticmethod
    def to_markdown(report: ContractRiskReport) -> str:
        """Render the one-page digest as Markdown."""
        lines = [
            f"# Contract Risk Scan — {report.metadata.file_name}",
            "",
            f"**Overall:** {_STATUS_LABEL[report.overall_status]}",
            f"**Pages scanned:** {report.metadata.page_count}",
            f"**Generated:** {report.generated_at.isoformat()}",
            "",
            "## Executive Summary",
            report.executive_summary,
            "",
            "## Traffic Light Counts",
            f"- Green protective signals: {report.green_count}",
            f"- Yellow caution items: {report.yellow_count}",
            f"- Red blockers: {report.red_count}",
            "",
        ]

        if report.risks:
            lines.extend(["## Red / Yellow Findings", ""])
            for idx, risk in enumerate(report.risks, start=1):
                lines.extend(ReportWriter._risk_to_markdown(idx, risk))
        else:
            lines.extend(["## Red / Yellow Findings", "No material automated risk findings.", ""])

        if report.green_flags:
            lines.extend(["## Green Protective Signals", ""])
            for flag in report.green_flags:
                lines.append(
                    f"- **{flag.title}** — page {flag.page_start}. {flag.reason}"
                )
            lines.append("")

        lines.extend(["## Recommended Next Action", report.recommended_next_action, ""])
        lines.append(
            "> Automated contract review is not legal advice. Use this to accelerate legal/business review, not replace counsel."
        )
        return "\n".join(lines)

    @staticmethod
    def _risk_to_markdown(idx: int, risk: ClauseRisk) -> list[str]:
        return [
            f"### {idx}. {risk.traffic_light.upper()} — {risk.title}",
            f"- **Category:** {risk.category.value.replace('_', ' ')}",
            f"- **Severity:** {risk.severity.value}",
            f"- **Page:** {risk.page_start}" + (f"-{risk.page_end}" if risk.page_end != risk.page_start else ""),
            f"- **Risk:** {risk.issue}",
            f"- **Business impact:** {risk.business_impact}",
            f"- **Exact language:** `{risk.exact_language}`",
            f"- **Recommended redline:** {risk.recommended_redline}",
            f"- **Confidence/source:** {risk.confidence:.2f} / {risk.source}",
            "",
        ]

    @staticmethod
    def to_html(report: ContractRiskReport) -> str:
        """Render standalone HTML with inline CSS for sandboxed preview."""
        risks_html = "".join(ReportWriter._risk_to_html(risk, idx) for idx, risk in enumerate(report.risks, 1))
        if not risks_html:
            risks_html = "<p class='empty'>No material automated red/yellow findings.</p>"

        green_html = "".join(
            f"<li><strong>{html.escape(flag.title)}</strong> — page {flag.page_start}. {html.escape(flag.reason)}</li>"
            for flag in report.green_flags
        ) or "<li>No explicit green protective signals detected.</li>"

        status_class = report.overall_status.value
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Contract Risk Scan — {html.escape(report.metadata.file_name)}</title>
<style>
:root {{ --green:#16a34a; --yellow:#ca8a04; --red:#dc2626; --ink:#111827; --muted:#6b7280; --card:#ffffff; --bg:#f8fafc; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; color:var(--ink); background:var(--bg); }}
main {{ max-width: 1080px; margin: 0 auto; padding: 32px 20px 56px; }}
.header {{ padding: 28px; border-radius: 24px; color:white; background: linear-gradient(135deg, #111827, #374151); box-shadow: 0 20px 60px rgba(15,23,42,.18); }}
.status-pill {{ display:inline-flex; align-items:center; gap:10px; padding: 9px 14px; border-radius: 999px; font-weight: 800; letter-spacing:.02em; background:white; color:#111827; }}
.dot {{ width:12px; height:12px; border-radius:50%; display:inline-block; }}
.dot.green {{ background:var(--green); }} .dot.yellow {{ background:var(--yellow); }} .dot.red {{ background:var(--red); }}
h1 {{ margin: 18px 0 6px; font-size: clamp(28px, 4vw, 44px); line-height:1.05; }}
.meta {{ color:#d1d5db; margin: 0; }}
.grid {{ display:grid; grid-template-columns: repeat(3, 1fr); gap:16px; margin: 20px 0; }}
.card {{ background:var(--card); border:1px solid #e5e7eb; border-radius:20px; padding:20px; box-shadow:0 10px 24px rgba(15,23,42,.06); }}
.count {{ font-size: 38px; font-weight: 900; line-height:1; }}
.label {{ color:var(--muted); margin-top:8px; font-weight:700; }}
.red-text {{ color:var(--red); }} .yellow-text {{ color:var(--yellow); }} .green-text {{ color:var(--green); }}
section {{ margin-top: 20px; }}
h2 {{ font-size: 22px; margin: 0 0 14px; }}
.risk {{ border-left: 8px solid #d1d5db; }}
.risk.red {{ border-left-color: var(--red); }} .risk.yellow {{ border-left-color: var(--yellow); }} .risk.green {{ border-left-color: var(--green); }}
.risk h3 {{ margin: 0 0 10px; font-size: 19px; }}
.tags {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }}
.tag {{ border-radius:999px; padding:5px 9px; background:#f3f4f6; color:#374151; font-size:12px; font-weight:800; text-transform:uppercase; }}
.quote {{ background:#0f172a; color:#e5e7eb; border-radius:14px; padding:14px; overflow-wrap:anywhere; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:13px; }}
.redline {{ background:#ecfdf5; border:1px solid #bbf7d0; border-radius:14px; padding:14px; }}
.empty {{ color:var(--muted); }}
.footer {{ color:var(--muted); font-size:13px; margin-top:20px; }}
@media (max-width: 760px) {{ .grid {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<main>
  <div class="header">
    <span class="status-pill"><span class="dot {status_class}"></span>{html.escape(_STATUS_LABEL[report.overall_status])}</span>
    <h1>{html.escape(report.metadata.file_name)}</h1>
    <p class="meta">Contract ID: {report.metadata.contract_id} · Pages scanned: {report.metadata.page_count} · Generated: {report.generated_at.isoformat()}</p>
  </div>

  <div class="grid">
    <div class="card"><div class="count green-text">{report.green_count}</div><div class="label">Green protective signals</div></div>
    <div class="card"><div class="count yellow-text">{report.yellow_count}</div><div class="label">Yellow caution items</div></div>
    <div class="card"><div class="count red-text">{report.red_count}</div><div class="label">Red blockers</div></div>
  </div>

  <section class="card">
    <h2>Executive Summary</h2>
    <p>{html.escape(report.executive_summary)}</p>
    <p><strong>Next action:</strong> {html.escape(report.recommended_next_action)}</p>
  </section>

  <section>
    <h2>Red / Yellow Findings</h2>
    {risks_html}
  </section>

  <section class="card">
    <h2>Green Protective Signals</h2>
    <ul>{green_html}</ul>
  </section>

  <p class="footer">Automated contract review is not legal advice. Use this to accelerate legal/business review, not replace counsel.</p>
</main>
</body>
</html>"""

    @staticmethod
    def _risk_to_html(risk: ClauseRisk, idx: int) -> str:
        page = f"{risk.page_start}-{risk.page_end}" if risk.page_end != risk.page_start else str(risk.page_start)
        return f"""
<article class="card risk {risk.traffic_light.value}">
  <h3>{idx}. {html.escape(risk.traffic_light.value.upper())} — {html.escape(risk.title)}</h3>
  <div class="tags">
    <span class="tag">{html.escape(risk.category.value.replace('_', ' '))}</span>
    <span class="tag">severity: {html.escape(risk.severity.value)}</span>
    <span class="tag">page {page}</span>
    <span class="tag">confidence {risk.confidence:.2f}</span>
    <span class="tag">{html.escape(risk.source)}</span>
  </div>
  <p><strong>Risk:</strong> {html.escape(risk.issue)}</p>
  <p><strong>Business impact:</strong> {html.escape(risk.business_impact)}</p>
  <p><strong>Exact language:</strong></p>
  <div class="quote">{html.escape(risk.exact_language)}</div>
  <p><strong>Recommended redline:</strong></p>
  <div class="redline">{html.escape(risk.recommended_redline)}</div>
</article>"""

    @staticmethod
    async def read_artifact(path: Path) -> bytes:
        """Read a report artifact asynchronously."""
        async with aiofiles.open(path, "rb") as handle:
            return await handle.read()

    @staticmethod
    def pretty_json(report: ContractRiskReport) -> str:
        """Return report JSON with stable indentation."""
        return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)
