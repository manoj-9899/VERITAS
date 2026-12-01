"""Register ORM models so SQLAlchemy metadata discovers every table."""

from backend.app.models.system import SystemMetadata

__all__ = ["SystemMetadata"]
