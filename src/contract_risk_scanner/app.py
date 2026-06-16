from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import structlog
from fastapi import BackgroundTasks, Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse

from contract_risk_scanner.analyzer import ContractAnalyzer
from contract_risk_scanner.config import get_settings
from contract_risk_scanner.drive import GoogleDriveClient, GoogleDriveIntegrationError
from contract_risk_scanner.logging_config import configure_logging
from contract_risk_scanner.models import ContractRiskReport, UploadResponse
from contract_risk_scanner.pdf import PdfExtractionError
from contract_risk_scanner.reporting import ReportWriter
from contract_risk_scanner.security import ApiTokenGuard, ReportUrlSigner, SlackSignatureVerifier
from contract_risk_scanner.slack import SlackClient, SlackIntegrationError
from contract_risk_scanner.storage import LocalStorage

configure_logging()
logger = structlog.get_logger(__name__)

settings = get_settings()
analyzer = ContractAnalyzer.from_settings(settings)
report_writer = ReportWriter(settings)
storage = LocalStorage(settings)
api_guard = ApiTokenGuard(settings)
report_signer = ReportUrlSigner(settings)
slack_verifier = SlackSignatureVerifier(settings)
slack_client = SlackClient(settings)
drive_client = GoogleDriveClient(settings)

_drive_task: asyncio.Task[None] | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Start optional Drive watcher and cleanly stop it on shutdown."""
    global _drive_task
    if settings.drive_poll_enabled:
        _drive_task = asyncio.create_task(_drive_poll_loop(), name="google-drive-poll-loop")
        logger.info("drive_poll_loop_started", interval_seconds=settings.drive_poll_seconds)
    try:
        yield
    finally:
        if _drive_task:
            _drive_task.cancel()
            try:
                await _drive_task
            except asyncio.CancelledError:
                logger.info("drive_poll_loop_stopped")


app = FastAPI(
    title="AI Contract Risk Scanner Agent",
    description="PDF contract ingestion, multi-vector risk scan, and traffic-light legal digest.",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health() -> dict[str, Any]:
    """Health check endpoint."""
    return {
        "status": "ok",
        "env": settings.app_env,
        "llm_enabled": settings.has_openai,
        "slack_enabled": settings.has_slack,
        "drive_poll_enabled": settings.drive_poll_enabled,
    }


@app.post(
    "/api/v1/contracts/upload",
    response_model=UploadResponse,
    dependencies=[Depends(api_guard.require_token)],
)
async def upload_contract(file: UploadFile = File(...)) -> UploadResponse:
    """Upload a PDF contract and receive signed report links."""
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only PDF files are accepted")

    pdf_bytes = await file.read()
    _validate_pdf_size(pdf_bytes)
    contract_id = str(uuid.uuid4())
    await storage.save_pdf(contract_id, file.filename, pdf_bytes)
    report = await _analyze_and_write(
        pdf_bytes=pdf_bytes,
        file_name=file.filename,
        source="api_upload",
        contract_id=contract_id,
    )
    urls = report_signer.signed_urls(contract_id)
    return UploadResponse(
        contract_id=contract_id,
        overall_status=report.overall_status,
        red_count=report.red_count,
        yellow_count=report.yellow_count,
        green_count=report.green_count,
        report_json_url=urls["json"],
        report_html_url=urls["html"],
        report_markdown_url=urls["markdown"],
    )


@app.get(
    "/api/v1/reports/{contract_id}/{filename}",
    dependencies=[Depends(report_signer.verify_report_url)],
)
async def get_report_artifact(contract_id: str, filename: str) -> FileResponse:
    """Serve signed report artifacts."""
    if filename not in {"report.json", "report.html", "report.md"}:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report artifact not found")
    path = settings.report_dir / contract_id / filename
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report artifact not found")
    media_type = {
        ".json": "application/json",
        ".html": "text/html; charset=utf-8",
        ".md": "text/markdown; charset=utf-8",
    }.get(Path(filename).suffix, "application/octet-stream")
    return FileResponse(path, media_type=media_type, filename=filename)


@app.post("/api/v1/slack/events")
async def slack_events(request: Request, background_tasks: BackgroundTasks) -> JSONResponse:
    """Slack Events API endpoint: receives file uploads and scans PDFs asynchronously."""
    raw_body = await request.body()
    await slack_verifier.verify(request, raw_body)

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON") from exc

    if payload.get("type") == "url_verification":
        return JSONResponse({"challenge": payload.get("challenge")})

    event = payload.get("event") or {}
    if not isinstance(event, dict):
        return JSONResponse({"ok": True, "ignored": "missing_event"})

    event_type = event.get("type")
    if event_type in {"file_shared", "message"}:
        background_tasks.add_task(_process_slack_event, event)
        return JSONResponse({"ok": True, "queued": True})

    return JSONResponse({"ok": True, "ignored": event_type})


@app.post(
    "/api/v1/drive/poll-once",
    dependencies=[Depends(api_guard.require_token)],
)
async def drive_poll_once() -> dict[str, Any]:
    """Manually poll the configured Google Drive folder once."""
    results = await _process_drive_once()
    return {"processed": len(results), "contracts": results}


async def _analyze_and_write(
    pdf_bytes: bytes, file_name: str, source: str, contract_id: str
) -> ContractRiskReport:
    try:
        report = await analyzer.analyze_pdf(
            pdf_bytes=pdf_bytes,
            file_name=file_name,
            source=source,
            contract_id=contract_id,
        )
    except PdfExtractionError as exc:
        logger.warning("pdf_extraction_failed", file_name=file_name, error=str(exc))
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    await report_writer.write(report)
    logger.info(
        "contract_scanned",
        contract_id=contract_id,
        source=source,
        status=report.overall_status.value,
        red=report.red_count,
        yellow=report.yellow_count,
    )
    return report


async def _process_slack_event(event: dict[str, Any]) -> None:
    try:
        file_name, pdf_bytes, channel = await slack_client.download_pdf_from_event(event)
        _validate_pdf_size(pdf_bytes)
        contract_id = str(uuid.uuid4())
        await storage.save_pdf(contract_id, file_name, pdf_bytes)
        report = await _analyze_and_write(
            pdf_bytes=pdf_bytes,
            file_name=file_name,
            source="slack",
            contract_id=contract_id,
        )
        urls = report_signer.signed_urls(contract_id)
        await slack_client.post_report(report, urls["html"], channel)
    except (SlackIntegrationError, HTTPException, Exception) as exc:
        logger.exception("slack_event_processing_failed", error=str(exc))


async def _process_drive_once() -> list[dict[str, Any]]:
    try:
        files = await drive_client.list_new_pdfs()
    except GoogleDriveIntegrationError as exc:
        logger.warning("drive_list_failed", error=str(exc))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    processed: list[dict[str, Any]] = []
    for drive_file in files:
        try:
            pdf_bytes = await drive_client.download_pdf(drive_file.file_id)
            _validate_pdf_size(pdf_bytes)
            contract_id = str(uuid.uuid4())
            await storage.save_pdf(contract_id, drive_file.name, pdf_bytes)
            report = await _analyze_and_write(
                pdf_bytes=pdf_bytes,
                file_name=drive_file.name,
                source=f"google_drive:{drive_file.file_id}",
                contract_id=contract_id,
            )
            await drive_client.mark_seen(drive_file.file_id)
            urls = report_signer.signed_urls(contract_id)
            processed.append(
                {
                    "contract_id": contract_id,
                    "drive_file_id": drive_file.file_id,
                    "file_name": drive_file.name,
                    "overall_status": report.overall_status.value,
                    "red_count": report.red_count,
                    "yellow_count": report.yellow_count,
                    "report_html_url": urls["html"],
                }
            )
        except Exception as exc:
            logger.exception(
                "drive_file_processing_failed",
                file_id=drive_file.file_id,
                name=drive_file.name,
                error=str(exc),
            )
    return processed


async def _drive_poll_loop() -> None:
    while True:
        try:
            await _process_drive_once()
        except Exception as exc:
            logger.warning("drive_poll_iteration_failed", error=str(exc))
        await asyncio.sleep(settings.drive_poll_seconds)


def _validate_pdf_size(pdf_bytes: bytes) -> None:
    max_bytes = settings.max_upload_mb * 1024 * 1024
    if not pdf_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty PDF upload")
    if len(pdf_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"PDF exceeds {settings.max_upload_mb} MB limit",
        )
