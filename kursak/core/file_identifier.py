"""Safe file metadata extraction."""

from __future__ import annotations

import os
from pathlib import Path

from kursak.core.exceptions import EmptyFileError, FileAccessError, FileTooLargeError
from kursak.models.schemas import FileMetadata


def _human_size(size: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


def identify_file(
    file_path: Path | str, *, max_size_mb: int = 100, follow_symlinks: bool = False
) -> FileMetadata:
    path = Path(file_path).expanduser()
    if path.is_symlink() and not follow_symlinks:
        raise FileAccessError(f"Symlinks are blocked by default: {file_path}")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise FileAccessError(f"Cannot resolve file path: {file_path}") from exc
    if not resolved.is_file():
        raise FileAccessError(f"Not a regular file: {file_path}")
    if not os.access(resolved, os.R_OK):
        raise FileAccessError(f"File is not readable: {file_path}")
    size = resolved.stat().st_size
    if size == 0:
        raise EmptyFileError("Empty files cannot be analyzed.")
    if size > max_size_mb * 1024 * 1024:
        raise FileTooLargeError(f"File exceeds configured maximum size ({max_size_mb} MB).")
    magic = resolved.read_bytes()[:16]
    magic_type = (
        "ELF executable/shared object"
        if magic.startswith(b"\x7fELF")
        else "text/script"
        if magic.startswith((b"#!", b"#!/"))
        else "unknown"
    )
    return FileMetadata(
        file_name=resolved.name,
        file_path=str(resolved),
        file_size_bytes=size,
        file_size_human=_human_size(size),
        extension=resolved.suffix.lower() or None,
        magic_bytes=magic.hex(),
        magic_type=magic_type,
        is_elf=magic.startswith(b"\x7fELF"),
        is_script=magic.startswith((b"#!", b"#!/")),
    )
