"""Archive Processing Engine for Kursak.

Provides safe, recursive extraction and payload discovery for archives (ZIP, TAR,
TAR.GZ, TGZ, GZ, BZ2, XZ, 7Z, RAR) with Zip Slip protection, password brute-forcing
for malware samples, resource limit safeguards (Archive Bomb detection), dynamic
backend selection (pyzipper AES + stdlib zipfile), debug logging, and priority-based
payload discovery.
"""

from __future__ import annotations

import bz2
import collections
import contextlib
import gzip
import logging
import lzma
import math
import os
import shutil
import struct
import tarfile
import tempfile
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from kursak.core.exceptions import (
    ArchiveBombError,
    ArchiveError,
    ArchivePasswordError,
    ArchiveSecurityError,
)
from kursak.core.hashing import compute_hashes
from kursak.models.schemas import ArchiveMetadata, ExtractedPayloadInfo

logger = logging.getLogger("kursak.archive")

# Try optional archive format libraries
try:
    import pyzipper  # type: ignore
except ImportError:
    pyzipper = None

try:
    import libarchive  # type: ignore
except ImportError:
    try:
        import libarchive.public as libarchive  # type: ignore
    except ImportError:
        libarchive = None

try:
    import py7zr  # type: ignore
except ImportError:
    py7zr = None

try:
    import rarfile  # type: ignore
except ImportError:
    rarfile = None


def inspect_zip_metadata(archive_file: Path) -> dict[str, Any]:
    """Inspect ZIP archive metadata including version, compression method, and encryption type."""
    try:
        with zipfile.ZipFile(archive_file, "r") as zf:
            infolist = zf.infolist()
            if not infolist:
                return {
                    "empty": True,
                    "version": "Unknown",
                    "compression": "Unknown",
                    "encryption": "None",
                    "is_encrypted": False,
                    "raw_compression_id": 0,
                }

            info = infolist[0]
            ver_num = info.extract_version or info.create_version
            version_str = f"{ver_num / 10:.1f}" if ver_num else "2.0"

            comp_map = {
                0: "Store",
                8: "Deflate",
                9: "Deflate64",
                12: "BZIP2",
                14: "LZMA",
                98: "PPMd",
                99: "WinZip AES",
            }
            comp_name = comp_map.get(info.compress_type, f"Unknown ({info.compress_type})")

            is_encrypted = any((z.flag_bits & 0x1) != 0 or z.compress_type == 99 for z in infolist)
            enc_name = "None"

            if is_encrypted:
                if info.compress_type == 99 or b"\x01\x99" in info.extra:
                    enc_name = "WinZip AES"
                    extra = info.extra
                    idx = 0
                    while idx + 4 <= len(extra):
                        header_id, data_len = struct.unpack_from("<HH", extra, idx)
                        if header_id == 0x9901 and data_len >= 7:
                            _, _, aes_strength, actual_comp = struct.unpack_from(
                                "<HHBH", extra, idx + 4
                            )
                            strength_map = {1: "AES-128", 2: "AES-192", 3: "AES-256"}
                            enc_name = f"WinZip {strength_map.get(aes_strength, 'AES')}"
                            comp_name = comp_map.get(actual_comp, f"Unknown ({actual_comp})")
                            break
                        idx += 4 + data_len
                elif (info.flag_bits & 0x40) != 0:
                    enc_name = "PKWARE Strong Encryption"
                else:
                    enc_name = "ZipCrypto"

            return {
                "empty": False,
                "version": version_str,
                "compression": comp_name,
                "encryption": enc_name,
                "is_encrypted": is_encrypted,
                "raw_compression_id": info.compress_type,
            }
    except zipfile.BadZipFile:
        return {
            "corrupt": True,
            "version": "Unknown",
            "compression": "Unknown",
            "encryption": "Unknown",
            "is_encrypted": False,
            "raw_compression_id": 0,
        }
    except Exception as exc:
        return {
            "error": str(exc),
            "version": "Unknown",
            "compression": "Unknown",
            "encryption": "Unknown",
            "is_encrypted": False,
            "raw_compression_id": 0,
        }


def compute_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of a byte string (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def _validate_safe_path(base_dir: Path, target_relative: str | Path) -> Path:
    """Validate that target_relative resolves safely inside base_dir (Zip Slip protection)."""
    str_path = str(target_relative)
    parts = str_path.replace("\\", "/").split("/")
    if ".." in parts:
        raise ArchiveSecurityError(
            f"Zip Slip traversal attempt detected (contains '..'): {target_relative}"
        )

    resolved_base = base_dir.resolve()
    dest_path = (base_dir / target_relative).resolve()

    try:
        if not dest_path.is_relative_to(resolved_base):
            raise ArchiveSecurityError(
                f"Zip Slip attempt detected (path escapes extraction directory): {target_relative}"
            )
    except ValueError as exc:
        raise ArchiveSecurityError(
            f"Zip Slip attempt detected (path resolution error): {target_relative}"
        ) from exc

    return dest_path


def detect_archive_format(file_path: Path) -> str | None:
    """Detect archive format using magic bytes and file extension inspection."""
    if not file_path.exists() or not file_path.is_file():
        return None

    try:
        with file_path.open("rb") as f:
            header = f.read(512)
    except OSError:
        return None

    if len(header) < 2:
        return None

    ext = file_path.name.lower()

    # ZIP format (PK\x03\x04 or PK\x05\x06)
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06")) or ext.endswith(".zip"):
        return "ZIP"

    # 7Z format
    if header.startswith(b"7z\xbc\xaf'\x1c") or ext.endswith(".7z"):
        return "7Z"

    # RAR format
    if header.startswith(b"Rar!\x1a\x07") or ext.endswith(".rar"):
        return "RAR"

    # BZ2 format
    if header.startswith(b"BZh") or ext.endswith(".bz2"):
        if ext.endswith(".tar.bz2"):
            return "TAR.BZ2"
        return "BZ2"

    # XZ format
    if header.startswith(b"\xfd7zXZ\x00") or ext.endswith(".xz"):
        if ext.endswith(".tar.xz"):
            return "TAR.XZ"
        return "XZ"

    # GZ / TAR.GZ
    if header.startswith(b"\x1f\x8b") or ext.endswith((".tar.gz", ".tgz", ".gz")):
        if ext.endswith((".tar.gz", ".tgz")):
            return "TAR.GZ"
        # Check if internal content is a TAR stream
        try:
            with gzip.open(file_path, "rb") as gz_f:
                sub_header = gz_f.read(512)
                if len(sub_header) >= 262 and sub_header[257:262] == b"ustar":
                    return "TAR.GZ"
        except Exception:  # noqa: S110 # nosec B110
            pass  # GZ header probe; non-critical failure
        return "GZ"

    # TAR format
    if (len(header) >= 262 and header[257:262] == b"ustar") or ext.endswith(".tar"):
        return "TAR"

    return None


class ArchiveProcessor:
    """Safe Archive Extractor & Payload Discovery Engine."""

    def __init__(
        self,
        file_path: Path | str,
        *,
        password: str | bytes | None = None,
        max_archive_size_mb: int = 500,
        max_extracted_size_mb: int = 2000,
        max_files: int = 1000,
        max_depth: int = 5,
        default_passwords: Sequence[str | bytes] | None = None,
        debug: bool = False,
    ) -> None:
        self.file_path = Path(file_path).resolve()
        self.password = password
        self.max_archive_size_bytes = max_archive_size_mb * 1024 * 1024
        self.max_extracted_size_bytes = max_extracted_size_mb * 1024 * 1024
        self.max_files = max_files
        self.max_depth = max_depth
        self.default_passwords = default_passwords or ["infected", "malware", "infected123"]
        self.debug = debug

        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self.extract_path: Path | None = None

        self.format: str | None = None
        self.is_archive: bool = False
        self.is_encrypted: bool = False
        self.password_used: str | None = None

        self.extracted_files_count: int = 0
        self.nested_archive_count: int = 0
        self.payloads: list[ExtractedPayloadInfo] = []
        self.primary_payload: ExtractedPayloadInfo | None = None
        self.archive_metadata: ArchiveMetadata | None = None

    def __enter__(self) -> ArchiveProcessor:
        self.process()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        """Safely delete all temporary extraction files."""
        if self._temp_dir is not None:
            with contextlib.suppress(OSError):
                self._temp_dir.cleanup()
            self._temp_dir = None
            self.extract_path = None

    def _log_debug(self, msg: str) -> None:
        """Output diagnostic debug message if debug mode is active."""
        if self.debug:
            logger.info(f"[DEBUG] [ArchiveProcessor] {msg}")
            print(f"[DEBUG] [ArchiveProcessor] {msg}")

    def process(self) -> None:
        """Execute archive detection, extraction, and payload discovery."""
        self.format = detect_archive_format(self.file_path)
        if not self.format:
            self.is_archive = False
            return

        self.is_archive = True
        archive_size = self.file_path.stat().st_size

        if archive_size > self.max_archive_size_bytes:
            raise ArchiveBombError(
                f"Archive size ({archive_size / (1024 * 1024):.1f} MB) exceeds maximum allowed size "
                f"({self.max_archive_size_bytes / (1024 * 1024):.0f} MB)."
            )

        self._temp_dir = tempfile.TemporaryDirectory(prefix="kursak-")
        self.extract_path = Path(self._temp_dir.name).resolve()

        archive_hashes = compute_hashes(self.file_path)
        self._extract_recursive(self.file_path, self.extract_path, depth=1)

        self._discover_payloads()
        if self.payloads and self.primary_payload:
            self.archive_metadata = ArchiveMetadata(
                format=self.format,
                is_encrypted=self.is_encrypted,
                password_used=self.password_used,
                extracted_files_count=self.extracted_files_count,
                nested_archive_count=self.nested_archive_count,
                selected_payload_name=self.primary_payload.file_name,
                selected_payload_sha256=self.primary_payload.sha256,
                archive_sha256=archive_hashes.sha256,
                payloads=self.payloads,
            )

    def _extract_recursive(self, archive_file: Path, target_dir: Path, depth: int) -> None:
        if depth > self.max_depth:
            raise ArchiveBombError(f"Maximum archive nesting depth ({self.max_depth}) exceeded.")

        fmt = detect_archive_format(archive_file)
        if not fmt:
            return

        if fmt == "ZIP":
            self._extract_zip(archive_file, target_dir, depth)
        elif fmt in ("TAR", "TAR.GZ", "TAR.BZ2", "TAR.XZ"):
            self._extract_tar(archive_file, target_dir, depth)
        elif fmt == "GZ":
            self._extract_single_gz(archive_file, target_dir)
        elif fmt == "BZ2":
            self._extract_single_bz2(archive_file, target_dir)
        elif fmt == "XZ":
            self._extract_single_xz(archive_file, target_dir)
        elif fmt == "7Z":
            self._extract_7z(archive_file, target_dir, depth)
        elif fmt == "RAR":
            self._extract_rar(archive_file, target_dir, depth)
        else:
            raise ArchiveError(f"Unsupported archive format: {fmt}")

        # Scan for nested archives inside target_dir
        for sub_path in list(target_dir.rglob("*")):
            if sub_path.is_file() and sub_path != archive_file:
                sub_fmt = detect_archive_format(sub_path)
                if sub_fmt:
                    self.nested_archive_count += 1
                    nested_target = sub_path.parent / f"_nested_{sub_path.name}"
                    nested_target.mkdir(exist_ok=True)
                    self._extract_recursive(sub_path, nested_target, depth=depth + 1)

    def _get_password_candidates(self) -> list[bytes]:
        """Return list of password candidates normalized as bytes."""
        candidates_raw: list[str | bytes] = []
        if self.password is not None:
            candidates_raw.append(self.password)

        defaults = self.default_passwords or ["infected", "malware", "infected123"]
        for default_pwd in defaults:
            if default_pwd not in candidates_raw:
                candidates_raw.append(default_pwd)

        results: list[bytes] = []
        for pwd in candidates_raw:
            b_val = pwd.encode("utf-8") if isinstance(pwd, str) else pwd
            if b_val not in results:
                results.append(b_val)
        return results

    def _perform_zip_extraction(self, zf: Any, target_dir: Path, pwd_bytes: bytes | None) -> None:
        """Extract entries from pyzipper ZipFile / AESZipFile safely."""
        infolist = zf.infolist()
        total_extracted = 0
        for zinfo in infolist:
            if zinfo.is_dir():
                continue
            dest_file = _validate_safe_path(target_dir, zinfo.filename)
            if zinfo.file_size > self.max_extracted_size_bytes:
                raise ArchiveBombError(f"Extracted file {zinfo.filename} exceeds max size.")
            total_extracted += zinfo.file_size
            if total_extracted > self.max_extracted_size_bytes:
                raise ArchiveBombError(
                    f"Total extracted size exceeds limit ({self.max_extracted_size_bytes / (1024 * 1024):.0f} MB)."
                )
            self.extracted_files_count += 1
            if self.extracted_files_count > self.max_files:
                raise ArchiveBombError(f"Maximum extracted file limit ({self.max_files}) exceeded.")

            dest_file.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(zinfo) as src, dest_file.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            mode = (zinfo.external_attr >> 16) & 0o777
            if mode:
                with contextlib.suppress(OSError):
                    dest_file.chmod(mode)

    def _perform_std_zip_extraction(
        self, zf: zipfile.ZipFile, target_dir: Path, pwd_bytes: bytes | None
    ) -> None:
        """Extract entries from standard library zipfile safely."""
        infolist = zf.infolist()
        total_extracted = 0
        for zinfo in infolist:
            if zinfo.is_dir():
                continue
            dest_file = _validate_safe_path(target_dir, zinfo.filename)
            if zinfo.file_size > self.max_extracted_size_bytes:
                raise ArchiveBombError(f"Extracted file {zinfo.filename} exceeds max size.")
            total_extracted += zinfo.file_size
            if total_extracted > self.max_extracted_size_bytes:
                raise ArchiveBombError(
                    f"Total extracted size exceeds limit ({self.max_extracted_size_bytes / (1024 * 1024):.0f} MB)."
                )
            self.extracted_files_count += 1
            if self.extracted_files_count > self.max_files:
                raise ArchiveBombError(f"Maximum extracted file limit ({self.max_files}) exceeded.")

            dest_file.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(zinfo, pwd=pwd_bytes) as src, dest_file.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            mode = (zinfo.external_attr >> 16) & 0o777
            if mode:
                with contextlib.suppress(OSError):
                    dest_file.chmod(mode)

    def _extract_zip_with_libarchive(
        self, archive_file: Path, target_dir: Path, pwd_bytes: bytes
    ) -> bool:
        """Attempt extraction using libarchive if installed."""
        if libarchive is None:
            return False
        try:
            if hasattr(libarchive, "file_reader"):
                with libarchive.file_reader(str(archive_file)) as reader:
                    for entry in reader:
                        if entry.isdir:
                            continue
                        dest_file = _validate_safe_path(target_dir, entry.pathname)
                        dest_file.parent.mkdir(parents=True, exist_ok=True)
                        with dest_file.open("wb") as dst:
                            for block in entry.get_blocks():
                                dst.write(block)
                        self.extracted_files_count += 1
                return True
        except Exception:
            return False
        return False

    def _determine_zip_failure_reason(self, zip_info: dict[str, Any], errors: list[str]) -> str:
        """Determine exact diagnostic reason for ZIP extraction failure."""
        if zip_info.get("empty"):
            return "Empty ZIP archive."

        if zip_info.get("corrupt"):
            return "Corrupted or invalid ZIP archive."

        raw_comp = zip_info.get("raw_compression_id")
        comp_name = zip_info.get("compression", "Unknown")
        enc_name = zip_info.get("encryption", "None")

        if raw_comp not in (
            zipfile.ZIP_STORED,
            zipfile.ZIP_DEFLATED,
            zipfile.ZIP_BZIP2,
            zipfile.ZIP_LZMA,
            99,
        ):
            return f"Unsupported compression method: {comp_name} (ID {raw_comp})"

        if ("WinZip AES" in enc_name or raw_comp == 99) and pyzipper is None:
            return "Unsupported AES encryption: ZIP archive uses WinZip AES encryption, which requires the 'pyzipper' package."

        if zip_info.get("is_encrypted"):
            return "Password attempts failed"

        if any(
            "crc" in e.lower() or "bad crc" in e.lower() or "checksum" in e.lower() for e in errors
        ):
            return "CRC mismatch during ZIP extraction."

        if any(
            "bad zipfile" in e.lower() or "corrupt" in e.lower() or "truncated" in e.lower()
            for e in errors
        ):
            return "Corrupted or invalid ZIP archive."

        if "WinZip AES" in enc_name and any(
            "not implemented" in e.lower() or "unsupported" in e.lower() for e in errors
        ):
            return f"Unsupported AES encryption: {enc_name} parameters not supported by current backends."

        err_msg = "; ".join(errors) if errors else "Unknown extraction failure"
        return f"Failed to extract ZIP archive: {err_msg}"

    def _extract_zip(self, archive_file: Path, target_dir: Path, depth: int) -> None:
        """Extract ZIP archive supporting ZipCrypto and WinZip AES via pyzipper -> zipfile -> libarchive."""
        zip_info = inspect_zip_metadata(archive_file)

        self._log_debug(
            f"Archive detected: {archive_file.name} (format: ZIP, size: {archive_file.stat().st_size} bytes)"
        )
        self._log_debug(f"ZIP version: {zip_info['version']}")
        self._log_debug(f"Compression method: {zip_info['compression']}")
        self._log_debug(f"Encryption method: {zip_info['encryption']}")

        if zip_info.get("empty"):
            self._log_debug("Reason extraction failed: Empty ZIP archive.")
            raise ArchiveError("Empty ZIP archive.")

        if zip_info.get("corrupt"):
            self._log_debug("Reason extraction failed: Corrupted or invalid ZIP archive.")
            raise ArchiveError("Corrupted or invalid ZIP archive.")

        is_encrypted = zip_info["is_encrypted"]
        if is_encrypted:
            self.is_encrypted = True

        passwords = self._get_password_candidates() if is_encrypted else [b""]
        if is_encrypted:
            pw_strs = [p.decode("utf-8", "replace") for p in passwords]
            self._log_debug(f"Password attempts: {pw_strs}")

        backend_errors: list[str] = []
        backend_selected: str | None = None
        pwd_used_bytes: bytes | None = None

        # ------------------------------------------------------------------
        # Preferred Backend 1: pyzipper (AES + ZipCrypto support)
        # ------------------------------------------------------------------
        if pyzipper is not None:
            # 1a. Try pyzipper.AESZipFile
            for pwd in passwords:
                try:
                    with pyzipper.AESZipFile(archive_file, "r") as zf:
                        if is_encrypted:
                            zf.setpassword(pwd)
                        infolist = zf.infolist()
                        if not infolist:
                            raise ArchiveError("Empty ZIP archive.")
                        for zinfo in infolist:
                            if not zinfo.is_dir():
                                with zf.open(zinfo) as test_f:
                                    test_f.read(64)
                                break
                        self._perform_zip_extraction(zf, target_dir, pwd if is_encrypted else None)
                        backend_selected = "pyzipper (AESZipFile)"
                        pwd_used_bytes = pwd if is_encrypted else None
                        break
                except (ArchiveBombError, ArchiveSecurityError, ArchiveError):
                    raise
                except Exception as exc:
                    err_str = f"pyzipper (AESZipFile) failed: {exc}"
                    backend_errors.append(err_str)

            if backend_selected is None:
                # 1b. Try pyzipper.ZipFile
                for pwd in passwords:
                    try:
                        with pyzipper.ZipFile(archive_file, "r") as zf:
                            if is_encrypted:
                                zf.setpassword(pwd)
                            infolist = zf.infolist()
                            if not infolist:
                                raise ArchiveError("Empty ZIP archive.")
                            for zinfo in infolist:
                                if not zinfo.is_dir():
                                    with zf.open(zinfo) as test_f:
                                        test_f.read(64)
                                    break
                            self._perform_zip_extraction(
                                zf, target_dir, pwd if is_encrypted else None
                            )
                            backend_selected = "pyzipper (ZipFile)"
                            pwd_used_bytes = pwd if is_encrypted else None
                            break
                    except (ArchiveBombError, ArchiveSecurityError, ArchiveError):
                        raise
                    except Exception as exc:
                        err_str = f"pyzipper (ZipFile) failed: {exc}"
                        backend_errors.append(err_str)

        # ------------------------------------------------------------------
        # Fallback Backend 2: stdlib zipfile (ZipCrypto support)
        # ------------------------------------------------------------------
        if backend_selected is None:
            for pwd in passwords:
                try:
                    with zipfile.ZipFile(archive_file, "r") as zf:
                        infolist = zf.infolist()
                        if not infolist:
                            raise ArchiveError("Empty ZIP archive.")
                        std_pwd = pwd if is_encrypted else None
                        for zinfo in infolist:
                            if not zinfo.is_dir():
                                with zf.open(zinfo, pwd=std_pwd) as test_f:
                                    test_f.read(64)
                                break
                        self._perform_std_zip_extraction(zf, target_dir, std_pwd)
                        backend_selected = "zipfile (stdlib)"
                        pwd_used_bytes = pwd if is_encrypted else None
                        break
                except (ArchiveBombError, ArchiveSecurityError, ArchiveError):
                    raise
                except Exception as exc:
                    err_str = f"zipfile (stdlib) failed: {exc}"
                    backend_errors.append(err_str)

        # ------------------------------------------------------------------
        # Fallback Backend 3: libarchive (if installed)
        # ------------------------------------------------------------------
        if backend_selected is None and libarchive is not None:
            for pwd in passwords:
                try:
                    if self._extract_zip_with_libarchive(
                        archive_file, target_dir, pwd if is_encrypted else b""
                    ):
                        backend_selected = "libarchive"
                        pwd_used_bytes = pwd if is_encrypted else None
                        break
                except (ArchiveBombError, ArchiveSecurityError, ArchiveError):
                    raise
                except Exception as exc:
                    err_str = f"libarchive failed: {exc}"
                    backend_errors.append(err_str)

        # ------------------------------------------------------------------
        # Outcome Handling & Diagnostics
        # ------------------------------------------------------------------
        if backend_selected is not None:
            self._log_debug(f"Backend selected: {backend_selected}")
            if is_encrypted and pwd_used_bytes is not None:
                self.password_used = pwd_used_bytes.decode("utf-8", "replace")
            return

        # Log errors and raise diagnostic exception
        self._log_debug(f"Backend errors: {backend_errors}")
        failure_reason = self._determine_zip_failure_reason(zip_info, backend_errors)
        self._log_debug(f"Reason extraction failed: {failure_reason}")

        if is_encrypted and failure_reason == "Password attempts failed":
            pw_strs = [p.decode("utf-8", "replace") for p in passwords]
            raise ArchivePasswordError(
                f"ZIP archive is encrypted. Password attempts failed: {pw_strs}"
            )

        raise ArchiveError(failure_reason)

    def _extract_tar(self, archive_file: Path, target_dir: Path, depth: int) -> None:
        try:
            with tarfile.open(archive_file, "r:*") as tf:
                total_extracted = 0
                for member in tf.getmembers():
                    if member.isdir():
                        continue
                    if member.issym() or member.islnk():
                        link_target = member.linkname
                        if ".." in link_target.replace("\\", "/").split("/"):
                            raise ArchiveSecurityError(
                                f"Unsafe symlink detected in archive: {member.name} -> {link_target}"
                            )

                    dest_file = _validate_safe_path(target_dir, member.name)
                    if member.size > self.max_extracted_size_bytes:
                        raise ArchiveBombError(
                            f"Extracted file {member.name} exceeds maximum allowed size."
                        )
                    total_extracted += member.size
                    if total_extracted > self.max_extracted_size_bytes:
                        raise ArchiveBombError("Total extracted size limit exceeded.")

                    self.extracted_files_count += 1
                    if self.extracted_files_count > self.max_files:
                        raise ArchiveBombError(
                            f"Maximum extracted file limit ({self.max_files}) exceeded."
                        )

                    dest_file.parent.mkdir(parents=True, exist_ok=True)
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        with fobj, dest_file.open("wb") as dst:
                            shutil.copyfileobj(fobj, dst)
                        if member.mode:
                            with contextlib.suppress(OSError):
                                dest_file.chmod(member.mode & 0o777)
        except (tarfile.TarError, OSError) as exc:
            if isinstance(exc, (ArchiveError, ArchiveBombError, ArchiveSecurityError)):
                raise
            raise ArchiveError(f"Corrupt or invalid TAR archive: {exc}") from exc

    def _extract_single_gz(self, archive_file: Path, target_dir: Path) -> None:
        out_filename = archive_file.stem
        if out_filename.endswith(".tar"):
            out_filename = out_filename[:-4]
        dest_file = _validate_safe_path(target_dir, out_filename)

        try:
            with gzip.open(archive_file, "rb") as src, dest_file.open("wb") as dst:
                extracted_bytes = 0
                while chunk := src.read(65536):
                    extracted_bytes += len(chunk)
                    if extracted_bytes > self.max_extracted_size_bytes:
                        raise ArchiveBombError("GZ extracted size limit exceeded.")
                    dst.write(chunk)
            self.extracted_files_count += 1
        except OSError as exc:
            if isinstance(exc, (ArchiveError, ArchiveBombError)):
                raise
            raise ArchiveError(f"Failed to decompress GZ file: {exc}") from exc

    def _extract_single_bz2(self, archive_file: Path, target_dir: Path) -> None:
        out_filename = archive_file.stem
        dest_file = _validate_safe_path(target_dir, out_filename)

        try:
            with bz2.open(archive_file, "rb") as src, dest_file.open("wb") as dst:
                extracted_bytes = 0
                while chunk := src.read(65536):
                    extracted_bytes += len(chunk)
                    if extracted_bytes > self.max_extracted_size_bytes:
                        raise ArchiveBombError("BZ2 extracted size limit exceeded.")
                    dst.write(chunk)
            self.extracted_files_count += 1
        except OSError as exc:
            if isinstance(exc, (ArchiveError, ArchiveBombError)):
                raise
            raise ArchiveError(f"Failed to decompress BZ2 file: {exc}") from exc

    def _extract_single_xz(self, archive_file: Path, target_dir: Path) -> None:
        out_filename = archive_file.stem
        dest_file = _validate_safe_path(target_dir, out_filename)

        try:
            with lzma.open(archive_file, "rb") as src, dest_file.open("wb") as dst:
                extracted_bytes = 0
                while chunk := src.read(65536):
                    extracted_bytes += len(chunk)
                    if extracted_bytes > self.max_extracted_size_bytes:
                        raise ArchiveBombError("XZ extracted size limit exceeded.")
                    dst.write(chunk)
            self.extracted_files_count += 1
        except (OSError, lzma.LZMAError) as exc:
            if isinstance(exc, (ArchiveError, ArchiveBombError)):
                raise
            raise ArchiveError(f"Failed to decompress XZ file: {exc}") from exc

    def _extract_7z(self, archive_file: Path, target_dir: Path, depth: int) -> None:
        if py7zr is None:
            raise ArchiveError("7z archive support requires 'py7zr' package.")
        try:
            with py7zr.SevenZipFile(archive_file, mode="r") as sz:
                all_files = sz.getnames()
                for fname in all_files:
                    _validate_safe_path(target_dir, fname)
                    self.extracted_files_count += 1
                    if self.extracted_files_count > self.max_files:
                        raise ArchiveBombError(
                            f"Maximum extracted file limit ({self.max_files}) exceeded."
                        )
                sz.extractall(path=target_dir)  # noqa: S202 # nosec B202
        except Exception as exc:
            if isinstance(exc, (ArchiveError, ArchiveBombError, ArchiveSecurityError)):
                raise
            raise ArchiveError(f"Failed to extract 7z archive: {exc}") from exc

    def _extract_rar(self, archive_file: Path, target_dir: Path, depth: int) -> None:
        if rarfile is None:
            raise ArchiveError("RAR archive support requires 'rarfile' package.")
        try:
            with rarfile.RarFile(archive_file) as rf:
                for rinfo in rf.infolist():
                    if rinfo.isdir():
                        continue
                    _validate_safe_path(target_dir, rinfo.filename)
                    self.extracted_files_count += 1
                    if self.extracted_files_count > self.max_files:
                        raise ArchiveBombError(
                            f"Maximum extracted file limit ({self.max_files}) exceeded."
                        )
                    rf.extract(rinfo, path=target_dir)
        except Exception as exc:
            if isinstance(exc, (ArchiveError, ArchiveBombError, ArchiveSecurityError)):
                raise
            raise ArchiveError(f"Failed to extract RAR archive: {exc}") from exc

    def _discover_payloads(self) -> None:
        if not self.extract_path:
            return

        candidates: list[tuple[float, ExtractedPayloadInfo]] = []
        for file_p in self.extract_path.rglob("*"):
            if not file_p.is_file():
                continue
            if file_p.name.startswith("_nested_"):
                continue

            size = file_p.stat().st_size
            if size == 0:
                continue

            try:
                with file_p.open("rb") as f:
                    content_head = f.read(65536)
                    f.seek(0)
                    full_content = f.read(1024 * 1024)
            except OSError:
                continue

            is_elf = content_head.startswith(b"\x7fELF")
            is_executable = os.access(file_p, os.X_OK)
            entropy = compute_entropy(full_content)

            # Priority scoring logic
            score = 0.0
            if is_elf:
                score += 10000.0
            if is_executable:
                score += 1000.0
            if entropy > 6.0:
                score += 500.0
            score += size / 1_000_000.0

            hashes = compute_hashes(file_p)
            payload_info = ExtractedPayloadInfo(
                file_name=file_p.name,
                file_path=str(file_p),
                file_size_bytes=size,
                sha256=hashes.sha256,
                is_primary=False,
                is_elf=is_elf,
                is_executable=is_executable,
                entropy=entropy,
                priority_score=round(score, 2),
            )
            candidates.append((score, payload_info))

        if not candidates:
            return

        candidates.sort(key=lambda x: x[0], reverse=True)
        top_payload = candidates[0][1]
        top_payload.is_primary = True
        self.primary_payload = top_payload

        self.payloads = [item[1] for item in candidates]
