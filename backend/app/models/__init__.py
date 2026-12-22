"""Register ORM models so SQLAlchemy metadata discovers every table."""

from backend.app.models.auth import AuthSession, AuthUser
from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.models.investigation import InvestigationReport
from backend.app.models.ledger_anchor import LedgerAnchorBlock
from backend.app.models.provenance import ProvenanceEventRecord
from backend.app.models.recipient import Recipient
from backend.app.models.system import SystemMetadata

__all__ = [
    "AuthSession",
    "AuthUser",
    "Document",
    "DocumentDistribution",
    "InvestigationReport",
    "LedgerAnchorBlock",
    "ProvenanceEventRecord",
    "Recipient",
    "SystemMetadata",
]
