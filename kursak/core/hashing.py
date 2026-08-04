"""Chunk-based cryptographic hashing."""

from __future__ import annotations

import hashlib
from pathlib import Path

from kursak.core.exceptions import FileAccessError
from kursak.models.schemas import HashResult


def compute_hashes(
    file_path: Path | str, *, chunk_size: int = 1024 * 1024, include_sha512: bool = False
) -> HashResult:
    path = Path(file_path).expanduser().resolve()
    if not path.is_file():
        raise FileAccessError(f"Not a readable regular file: {file_path}")
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512() if include_sha512 else None
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            if sha512:
                sha512.update(chunk)
    return HashResult(
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        sha512=sha512.hexdigest() if sha512 else None,
    )
