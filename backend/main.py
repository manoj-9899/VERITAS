"""Uvicorn entry point for VERITAS backend (`uvicorn backend.main:app`)."""

from backend.app.core.config import get_settings
from backend.app.main import app

__all__ = ["app"]

if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "backend.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.environment == "development",
    )
