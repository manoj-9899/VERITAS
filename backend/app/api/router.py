"""Top-level API router mounting all feature route groups."""

from fastapi import APIRouter

from backend.app.api.routes.auth import router as auth_router
from backend.app.api.routes.documents import router as documents_router
from backend.app.api.routes.investigations import router as investigations_router
from backend.app.api.routes.ledger import router as ledger_router
from backend.app.api.routes.provenance import router as provenance_router
from backend.app.api.routes.recipients import router as recipients_router
from backend.app.api.routes.system import router as system_router

api_router = APIRouter(prefix="/api")
api_router.include_router(auth_router)
api_router.include_router(system_router)
api_router.include_router(recipients_router)
api_router.include_router(documents_router)
api_router.include_router(provenance_router)
api_router.include_router(ledger_router)
api_router.include_router(investigations_router)
