"""SQLAlchemy declarative base class shared across all ORM models."""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class for all VERITAS SQLAlchemy models."""
