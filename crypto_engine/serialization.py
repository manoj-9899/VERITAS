"""Deterministic canonical JSON serialization and domain separation helpers."""

from __future__ import annotations

import json
from typing import Any

from crypto_engine.exceptions import SerializationError


def _validate_canonical_value(value: Any, path: str = "$") -> None:
    """Reject ambiguous or unsupported Python types before canonical serialization."""
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        raise SerializationError(
            f"Floating-point values are not permitted in canonical payloads (at {path})."
        )
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_canonical_value(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise SerializationError(
                    f"Dictionary keys must be strings in canonical payloads (got {type(key).__name__} at {path})."
                )
            _validate_canonical_value(item, f"{path}.{key}")
        return
    raise SerializationError(
        f"Unsupported type '{type(value).__name__}' in canonical payload at {path}."
    )


def canonical_json_str(payload: Any) -> str:
    """Serialize payload to a deterministic canonical JSON string."""
    _validate_canonical_value(payload)
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise SerializationError(f"Failed to serialize canonical payload: {exc}") from exc


def canonical_serialize(payload: Any) -> bytes:
    """Serialize payload to deterministic UTF-8 canonical JSON bytes."""
    return canonical_json_str(payload).encode("utf-8")


def domain_separate(domain: str, payload: bytes) -> bytes:
    """Prepend an explicit length-delimited domain tag to raw payload bytes."""
    if not isinstance(domain, str) or not domain:
        raise SerializationError("Domain separator must be a non-empty string.")
    if not isinstance(payload, (bytes, bytearray)):
        raise SerializationError("Payload for domain separation must be bytes.")

    domain_bytes = domain.encode("utf-8")
    return len(domain_bytes).to_bytes(4, "big") + domain_bytes + bytes(payload)
