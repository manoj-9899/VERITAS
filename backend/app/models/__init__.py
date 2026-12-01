"""Register ORM models so SQLAlchemy metadata discovers every table."""

from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.models.ledger_anchor import LedgerAnchorBlock
from backend.app.models.provenance import ProvenanceEventRecord
from backend.app.models.recipient import Recipient
from backend.app.models.system import SystemMetadata

__all__ = [
    "Document",
    "DocumentDistribution",
    "LedgerAnchorBlock",
    "ProvenanceEventRecord",
    "Recipient",
    "SystemMetadata",
]
