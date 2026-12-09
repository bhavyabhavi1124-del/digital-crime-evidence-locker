"""Streaming SHA-256 hashing and safe storage path resolution helpers."""

import hashlib
from pathlib import Path


CHUNK_SIZE = 65536


def compute_file_sha256(file_path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Calculate lowercase hex SHA-256 digest of a file using chunked reads."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def resolve_safe_storage_path(storage_root: str | Path, relative_path: str) -> Path:
    """Resolve a stored evidence path and verify it stays inside storage_root."""
    root = Path(storage_root).resolve()
    candidate = (root / relative_path).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError("Resolved evidence path escapes configured storage root.")
    return candidate
