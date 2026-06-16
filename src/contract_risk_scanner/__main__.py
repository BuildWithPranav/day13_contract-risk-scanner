from __future__ import annotations

import uvicorn

from contract_risk_scanner.config import get_settings


def main() -> None:
    """Run the FastAPI app with uvicorn."""
    settings = get_settings()
    uvicorn.run(
        "contract_risk_scanner.app:app",
        host=settings.host,
        port=settings.port,
        reload=settings.app_env == "development",
    )


if __name__ == "__main__":
    main()
