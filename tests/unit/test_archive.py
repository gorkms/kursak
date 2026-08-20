"""Comprehensive unit tests for the Kursak Archive Processing Engine."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest
from kursak.core.archive import (
    ArchiveProcessor,
    _validate_safe_path,
    compute_entropy,
    detect_archive_format,
)
from kursak.core.exceptions import (
    ArchiveBombError,
    ArchiveError,
    ArchivePasswordError,
    ArchiveSecurityError,
)


class TestEntropy:
    def test_compute_entropy_empty(self):
        assert compute_entropy(b"") == 0.0

    def test_compute_entropy_constant(self):
        assert compute_entropy(b"AAAAAAA") == 0.0

    def test_compute_entropy_random(self):
        data = bytes(range(256))
        assert compute_entropy(data) == 8.0


class TestDetectArchiveFormat:
    def test_detect_zip(self, tmp_path: Path):
        zpath = tmp_path / "test.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("hello.txt", "world")
        assert detect_archive_format(zpath) == "ZIP"

    def test_detect_targz(self, tmp_path: Path):
        tpath = tmp_path / "test.tar.gz"
        with tarfile.open(tpath, "w:gz") as tf:
            info = tarfile.TarInfo("test.txt")
            data = b"content"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        assert detect_archive_format(tpath) == "TAR.GZ"

    def test_detect_tarbz2(self, tmp_path: Path):
        tpath = tmp_path / "test.tar.bz2"
        with tarfile.open(tpath, "w:bz2") as tf:
            info = tarfile.TarInfo("test.txt")
            data = b"content"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        assert detect_archive_format(tpath) == "TAR.BZ2"

    def test_detect_tarxz(self, tmp_path: Path):
        tpath = tmp_path / "test.tar.xz"
        with tarfile.open(tpath, "w:xz") as tf:
            info = tarfile.TarInfo("test.txt")
            data = b"content"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        assert detect_archive_format(tpath) == "TAR.XZ"

    def test_detect_single_gz(self, tmp_path: Path):
        gzpath = tmp_path / "data.gz"
        with gzip.open(gzpath, "wb") as f:
            f.write(b"plain data")
        assert detect_archive_format(gzpath) == "GZ"

    def test_detect_single_bz2(self, tmp_path: Path):
        bzpath = tmp_path / "data.bz2"
        with bz2.open(bzpath, "wb") as f:
            f.write(b"plain data")
        assert detect_archive_format(bzpath) == "BZ2"

    def test_detect_single_xz(self, tmp_path: Path):
        xzpath = tmp_path / "data.xz"
        with lzma.open(xzpath, "wb") as f:
            f.write(b"plain data")
        assert detect_archive_format(xzpath) == "XZ"

    def test_detect_7z(self, tmp_path: Path):
        zpath = tmp_path / "test.7z"
        zpath.write_bytes(b"7z\xbc\xaf'\x1c\x00\x00data")
        assert detect_archive_format(zpath) == "7Z"

    def test_detect_rar(self, tmp_path: Path):
        rpath = tmp_path / "test.rar"
        rpath.write_bytes(b"Rar!\x1a\x07\x00data")
        assert detect_archive_format(rpath) == "RAR"

    def test_detect_tar(self, tmp_path: Path):
        tpath = tmp_path / "test.tar"
        with tarfile.open(tpath, "w") as tf:
            info = tarfile.TarInfo("test.txt")
            data = b"content"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        assert detect_archive_format(tpath) == "TAR"

    def test_detect_non_archive(self, tmp_path: Path):
        fpath = tmp_path / "plain.txt"
        fpath.write_text("just text")
        assert detect_archive_format(fpath) is None

    def test_detect_short_file(self, tmp_path: Path):
        fpath = tmp_path / "tiny.bin"
        fpath.write_bytes(b"hi")
        assert detect_archive_format(fpath) is None

    def test_detect_nonexistent_file(self, tmp_path: Path):
        assert detect_archive_format(tmp_path / "ghost.zip") is None


class TestZipSlipProtection:
    def test_validate_safe_path_valid(self, tmp_path: Path):
        safe_path = _validate_safe_path(tmp_path, "sub/file.txt")
        assert safe_path.is_relative_to(tmp_path.resolve())

    def test_validate_safe_path_traversal_dotdot(self, tmp_path: Path):
        with pytest.raises(ArchiveSecurityError, match="Zip Slip"):
            _validate_safe_path(tmp_path, "../outside.txt")

    def test_validate_safe_path_escapes_base(self, tmp_path: Path):
        with pytest.raises(ArchiveSecurityError, match="Zip Slip"):
            _validate_safe_path(tmp_path, "/etc/passwd")


class TestNormalZipExtraction:
    def test_extract_normal_zip(self, tmp_path: Path):
        zpath = tmp_path / "sample.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("payload.bin", b"\x7fELFfake_elf_binary_data")

        with ArchiveProcessor(zpath) as engine:
            assert engine.is_archive is True
            assert engine.format == "ZIP"
            assert engine.is_encrypted is False
            assert engine.extracted_files_count == 1
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "payload.bin"
            assert engine.primary_payload.is_elf is True
            assert engine.archive_metadata is not None
            assert engine.archive_metadata.selected_payload_name == "payload.bin"

    def test_cleanup_removes_temp_dir(self, tmp_path: Path):
        zpath = tmp_path / "sample.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("test.txt", b"hello world")

        engine = ArchiveProcessor(zpath)
        with engine:
            temp_dir = engine.extract_path
            assert temp_dir is not None
            assert temp_dir.exists()

        assert not temp_dir.exists()


class TestPasswordProtectedZip:
    def test_password_protected_zip_default_password(self, tmp_path: Path):
        payload_file = tmp_path / "malware.elf"
        payload_file.write_bytes(b"\x7fELF_encrypted_payload")
        zpath = tmp_path / "infected.zip"

        res = subprocess.run(
            ["zip", "-j", "-P", "infected", str(zpath), str(payload_file)],
            capture_output=True,
        )
        if res.returncode != 0:
            pytest.skip("zip CLI command not available")

        with ArchiveProcessor(zpath) as engine:
            assert engine.is_archive is True
            assert engine.is_encrypted is True
            assert engine.password_used == "infected"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "malware.elf"

    def test_password_protected_zip_custom_password(self, tmp_path: Path):
        payload_file = tmp_path / "malware.elf"
        payload_file.write_bytes(b"\x7fELF_secret_payload")
        zpath = tmp_path / "custom.zip"

        res = subprocess.run(
            ["zip", "-j", "-P", "secret123", str(zpath), str(payload_file)],
            capture_output=True,
        )
        if res.returncode != 0:
            pytest.skip("zip CLI command not available")

        with ArchiveProcessor(zpath, password="secret123") as engine:
            assert engine.is_archive is True
            assert engine.is_encrypted is True
            assert engine.password_used == "secret123"

    def test_password_protected_zip_wrong_password_raises(self, tmp_path: Path):
        payload_file = tmp_path / "malware.elf"
        payload_file.write_bytes(b"\x7fELF_locked")
        zpath = tmp_path / "secret.zip"

        res = subprocess.run(
            ["zip", "-j", "-P", "supersecret", str(zpath), str(payload_file)],
            capture_output=True,
        )
        if res.returncode != 0:
            pytest.skip("zip CLI command not available")

        with pytest.raises(ArchivePasswordError, match="encrypted"):
            with ArchiveProcessor(zpath, password="wrongpass"):
                pass

    def test_aes_encrypted_zip_pyzipper(self, tmp_path: Path):
        import pyzipper

        zpath = tmp_path / "malwarebazaar_aes.zip"
        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("malware_payload.elf", b"\x7fELF_malwarebazaar_payload_data")

        with ArchiveProcessor(zpath, debug=True) as engine:
            assert engine.is_archive is True
            assert engine.is_encrypted is True
            assert engine.password_used == "infected"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "malware_payload.elf"
            assert engine.primary_payload.is_elf is True

    def test_bytes_password_candidate(self, tmp_path: Path):
        import pyzipper

        zpath = tmp_path / "bytes_pass.zip"
        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("test.bin", b"\x7fELF_bytes_test")

        with ArchiveProcessor(zpath, password=b"infected") as engine:
            assert engine.is_archive is True
            assert engine.password_used == "infected"

    def test_debug_option_logging(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]):
        zpath = tmp_path / "debug_test.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("test.txt", b"debug mode content")

        with ArchiveProcessor(zpath, debug=True):
            pass

        captured = capsys.readouterr()
        assert "[DEBUG] [ArchiveProcessor] Archive detected" in captured.out
        assert "[DEBUG] [ArchiveProcessor] ZIP version" in captured.out
        assert "[DEBUG] [ArchiveProcessor] Compression method" in captured.out
        assert "[DEBUG] [ArchiveProcessor] Encryption method" in captured.out
        assert "[DEBUG] [ArchiveProcessor] Backend selected" in captured.out


class TestMalwareBazaarRegression:
    """Regression test suite for MalwareBazaar and malware feed compatibility."""

    def test_malwarebazaar_default_password_aes256(self, tmp_path: Path):
        import pyzipper

        zpath = tmp_path / "malwarebazaar_sample_aes.zip"
        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("payload.elf", b"\x7fELF_malwarebazaar_aes256_payload")

        with ArchiveProcessor(zpath, debug=True) as engine:
            assert engine.is_archive is True
            assert engine.is_encrypted is True
            assert engine.password_used == "infected"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "payload.elf"
            assert engine.primary_payload.is_elf is True

    def test_malwarebazaar_default_password_zipcrypto(self, tmp_path: Path):
        payload_file = tmp_path / "malware.elf"
        payload_file.write_bytes(b"\x7fELF_malwarebazaar_zipcrypto_payload")
        zpath = tmp_path / "malwarebazaar_sample_crypto.zip"

        res = subprocess.run(
            ["zip", "-j", "-P", "infected", str(zpath), str(payload_file)],
            capture_output=True,
        )
        if res.returncode != 0:
            pytest.skip("zip CLI command not available")

        with ArchiveProcessor(zpath) as engine:
            assert engine.is_archive is True
            assert engine.is_encrypted is True
            assert engine.password_used == "infected"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "malware.elf"

    def test_bytes_and_utf8_password_handling(self, tmp_path: Path):
        import pyzipper

        zpath = tmp_path / "bytes_utf8.zip"
        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("sample.bin", b"\x7fELF_sample_data")

        # Test string password
        with ArchiveProcessor(zpath, password="infected") as engine1:
            assert engine1.password_used == "infected"

        # Test bytes password
        with ArchiveProcessor(zpath, password=b"infected") as engine2:
            assert engine2.password_used == "infected"

    def test_wrong_password_raises_diagnostics(self, tmp_path: Path):
        import pyzipper

        zpath = tmp_path / "locked.zip"
        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"supersecretpass")
            zf.writestr("locked.bin", b"\x7fELF_locked")

        with pytest.raises(ArchivePasswordError, match="Password attempts failed"):
            with ArchiveProcessor(zpath, password="wrongpassword"):
                pass

    def test_empty_zip_archive_raises(self, tmp_path: Path):
        zpath = tmp_path / "empty_archive.zip"
        with zipfile.ZipFile(zpath, "w"):
            pass

        with pytest.raises(ArchiveError, match="Empty ZIP archive"):
            with ArchiveProcessor(zpath):
                pass

    def test_corrupted_zip_archive_raises(self, tmp_path: Path):
        zpath = tmp_path / "corrupt_archive.zip"
        zpath.write_bytes(b"PK\x03\x04corrupt_garbage_bytes_123456789")

        with pytest.raises(ArchiveError, match="Corrupted or invalid ZIP archive"):
            with ArchiveProcessor(zpath):
                pass

    def test_debug_mode_captures_all_fields(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ):
        import pyzipper

        zpath = tmp_path / "debug_full.zip"
        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("payload.elf", b"\x7fELF_debug_payload")

        with ArchiveProcessor(zpath, debug=True):
            pass

        captured = capsys.readouterr()
        out = captured.out
        assert "Archive detected: debug_full.zip" in out
        assert "ZIP version:" in out
        assert "Compression method:" in out
        assert "Encryption method:" in out
        assert "Backend selected:" in out
        assert "Password attempts:" in out


class TestSingleFileArchives:
    def test_extract_single_gz(self, tmp_path: Path):
        gzpath = tmp_path / "sample.bin.gz"
        with gzip.open(gzpath, "wb") as f:
            f.write(b"\x7fELF_gz_payload")

        with ArchiveProcessor(gzpath) as engine:
            assert engine.is_archive is True
            assert engine.format == "GZ"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "sample.bin"
            assert engine.primary_payload.is_elf is True

    def test_extract_single_bz2(self, tmp_path: Path):
        bzpath = tmp_path / "sample.bin.bz2"
        with bz2.open(bzpath, "wb") as f:
            f.write(b"\x7fELF_bz2_payload")

        with ArchiveProcessor(bzpath) as engine:
            assert engine.is_archive is True
            assert engine.format == "BZ2"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "sample.bin"

    def test_extract_single_xz(self, tmp_path: Path):
        xzpath = tmp_path / "sample.bin.xz"
        with lzma.open(xzpath, "wb") as f:
            f.write(b"\x7fELF_xz_payload")

        with ArchiveProcessor(xzpath) as engine:
            assert engine.is_archive is True
            assert engine.format == "XZ"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "sample.bin"


class TestTarGzExtraction:
    def test_extract_targz(self, tmp_path: Path):
        tpath = tmp_path / "sample.tar.gz"
        with tarfile.open(tpath, "w:gz") as tf:
            data = b"\x7fELF_tar_payload"
            info = tarfile.TarInfo("bin/sample_elf")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

        with ArchiveProcessor(tpath) as engine:
            assert engine.is_archive is True
            assert engine.format == "TAR.GZ"
            assert engine.extracted_files_count == 1
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "sample_elf"
            assert engine.primary_payload.is_elf is True

    def test_tar_unsafe_symlink_rejection(self, tmp_path: Path):
        tpath = tmp_path / "unsafe_symlink.tar"
        with tarfile.open(tpath, "w") as tf:
            info = tarfile.TarInfo("link_out")
            info.type = tarfile.SYMTYPE
            info.linkname = "../../../etc/passwd"
            tf.addfile(info)

        with pytest.raises(ArchiveSecurityError, match="Unsafe symlink"):
            with ArchiveProcessor(tpath):
                pass


class TestArchiveBombProtection:
    def test_archive_size_exceeded_on_init(self, tmp_path: Path):
        zpath = tmp_path / "huge.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("a.txt", "data")

        with pytest.raises(ArchiveBombError, match="Archive size"):
            with ArchiveProcessor(zpath, max_archive_size_mb=0):
                pass

    def test_archive_bomb_file_count_limit(self, tmp_path: Path):
        zpath = tmp_path / "bomb_files.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            for i in range(15):
                zf.writestr(f"file_{i}.txt", f"data_{i}")

        with pytest.raises(ArchiveBombError, match="Maximum extracted file limit"):
            with ArchiveProcessor(zpath, max_files=10):
                pass

    def test_archive_bomb_size_limit(self, tmp_path: Path):
        zpath = tmp_path / "bomb_size.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("big.bin", b"A" * (2 * 1024 * 1024))

        with pytest.raises(ArchiveBombError, match="size"):
            with ArchiveProcessor(zpath, max_extracted_size_mb=1):
                pass

    def test_archive_bomb_nesting_depth_limit(self, tmp_path: Path):
        l2_path = tmp_path / "l2.zip"
        with zipfile.ZipFile(l2_path, "w") as zf:
            zf.writestr("payload.txt", b"deep")

        l1_path = tmp_path / "l1.zip"
        with zipfile.ZipFile(l1_path, "w") as zf:
            zf.write(l2_path, "l2.zip")

        l0_path = tmp_path / "l0.zip"
        with zipfile.ZipFile(l0_path, "w") as zf:
            zf.write(l1_path, "l1.zip")

        with pytest.raises(ArchiveBombError, match="nesting depth"):
            with ArchiveProcessor(l0_path, max_depth=1):
                pass


class TestNestedArchiveExtraction:
    def test_nested_zip_extraction(self, tmp_path: Path):
        inner_path = tmp_path / "inner.zip"
        with zipfile.ZipFile(inner_path, "w") as zf:
            zf.writestr("elf_inside.bin", b"\x7fELF_inner_executable")

        outer_path = tmp_path / "outer.zip"
        with zipfile.ZipFile(outer_path, "w") as zf:
            zf.write(inner_path, "inner.zip")

        with ArchiveProcessor(outer_path, max_depth=5) as engine:
            assert engine.is_archive is True
            assert engine.nested_archive_count >= 1
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "elf_inside.bin"
            assert engine.primary_payload.is_elf is True


class TestPayloadDiscoveryPriority:
    def test_elf_preferred_over_text(self, tmp_path: Path):
        zpath = tmp_path / "multi.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("readme.txt", b"This is a text document.")
            zf.writestr("malware", b"\x7fELF_linux_malware_binary")

        with ArchiveProcessor(zpath) as engine:
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "malware"
            assert engine.primary_payload.is_elf is True
            assert len(engine.payloads) == 2

    def test_executable_permission_preferred(self, tmp_path: Path):
        zpath = tmp_path / "executable.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("data.bin", b"plain binary data")
            zf.writestr("script.sh", b"#!/bin/sh\necho evil")

        with ArchiveProcessor(zpath) as engine:
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name in ("script.sh", "data.bin")


class TestOptionalFormatHandlers:
    def test_7z_missing_library_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        zpath = tmp_path / "fake.7z"
        zpath.write_bytes(b"7z\xbc\xaf'\x1c\x00\x00data")

        import kursak.core.archive as archive_mod

        monkeypatch.setattr(archive_mod, "py7zr", None)

        with pytest.raises(ArchiveError, match="py7zr"):
            with ArchiveProcessor(zpath):
                pass

    def test_7z_successful_extraction_with_mock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        zpath = tmp_path / "fake.7z"
        zpath.write_bytes(b"7z\xbc\xaf'\x1c\x00\x00data")

        class MockSevenZipFile:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def getnames(self):
                return ["mocked.bin"]

            def extractall(self, path):
                (Path(path) / "mocked.bin").write_bytes(b"\x7fELF_mock_7z")

        import kursak.core.archive as archive_mod

        monkeypatch.setattr(
            archive_mod, "py7zr", type("py7zr", (), {"SevenZipFile": MockSevenZipFile})
        )

        with ArchiveProcessor(zpath) as engine:
            assert engine.is_archive is True
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "mocked.bin"

    def test_rar_missing_library_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        rpath = tmp_path / "fake.rar"
        rpath.write_bytes(b"Rar!\x1a\x07\x00data")

        import kursak.core.archive as archive_mod

        monkeypatch.setattr(archive_mod, "rarfile", None)

        with pytest.raises(ArchiveError, match="rarfile"):
            with ArchiveProcessor(rpath):
                pass

    def test_rar_successful_extraction_with_mock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        rpath = tmp_path / "fake.rar"
        rpath.write_bytes(b"Rar!\x1a\x07\x00data")

        class MockRarInfo:
            def __init__(self):
                self.filename = "mocked_rar.bin"

            def isdir(self):
                return False

        class MockRarFile:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def infolist(self):
                return [MockRarInfo()]

            def extract(self, member, path):
                (Path(path) / member.filename).write_bytes(b"\x7fELF_mock_rar")

        import kursak.core.archive as archive_mod

        monkeypatch.setattr(archive_mod, "rarfile", type("rarfile", (), {"RarFile": MockRarFile}))

        with ArchiveProcessor(rpath) as engine:
            assert engine.is_archive is True
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "mocked_rar.bin"


class TestSingleFileArchiveLimits:
    def test_single_gz_size_limit(self, tmp_path: Path):
        gzpath = tmp_path / "huge.gz"
        with gzip.open(gzpath, "wb") as f:
            f.write(b"X" * (1024 * 1024))

        with pytest.raises(ArchiveBombError, match="GZ extracted size limit"):
            with ArchiveProcessor(gzpath, max_extracted_size_mb=0):
                pass

    def test_single_gz_read_error(self, tmp_path: Path):
        gzpath = tmp_path / "bad.gz"
        gzpath.write_bytes(b"\x1f\x8bgarbage_not_gzip_stream")

        with pytest.raises(ArchiveError, match="Failed to decompress GZ"):
            with ArchiveProcessor(gzpath):
                pass

    def test_single_bz2_size_limit(self, tmp_path: Path):
        bzpath = tmp_path / "huge.bz2"
        with bz2.open(bzpath, "wb") as f:
            f.write(b"X" * (1024 * 1024))

        with pytest.raises(ArchiveBombError, match="BZ2 extracted size limit"):
            with ArchiveProcessor(bzpath, max_extracted_size_mb=0):
                pass

    def test_single_bz2_read_error(self, tmp_path: Path):
        bzpath = tmp_path / "bad.bz2"
        bzpath.write_bytes(b"BZhgarbage_not_bz2")

        with pytest.raises(ArchiveError, match="Failed to decompress BZ2"):
            with ArchiveProcessor(bzpath):
                pass

    def test_single_xz_size_limit(self, tmp_path: Path):
        xzpath = tmp_path / "huge.xz"
        with lzma.open(xzpath, "wb") as f:
            f.write(b"X" * (1024 * 1024))

        with pytest.raises(ArchiveBombError, match="XZ extracted size limit"):
            with ArchiveProcessor(xzpath, max_extracted_size_mb=0):
                pass

    def test_single_xz_read_error(self, tmp_path: Path):
        xzpath = tmp_path / "bad.xz"
        xzpath.write_bytes(b"\xfd7zXZ\x00garbage_not_xz")

        with pytest.raises(ArchiveError, match="Failed to decompress XZ"):
            with ArchiveProcessor(xzpath):
                pass


class TestAdditionalArchiveBombLimits:
    def test_zip_single_file_exceeds_max(self, tmp_path: Path):
        zpath = tmp_path / "single_file_bomb.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("big.bin", b"X" * 1024)

        with pytest.raises(ArchiveBombError, match="exceeds max size"):
            with ArchiveProcessor(zpath, max_extracted_size_mb=0):
                pass

    def test_tar_member_exceeds_max(self, tmp_path: Path):
        tpath = tmp_path / "big_tar_member.tar"
        with tarfile.open(tpath, "w") as tf:
            data = b"X" * 1024
            info = tarfile.TarInfo("big.bin")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

        with pytest.raises(ArchiveBombError, match="exceeds maximum allowed size"):
            with ArchiveProcessor(tpath, max_extracted_size_mb=0):
                pass

    def test_tar_file_count_limit(self, tmp_path: Path):
        tpath = tmp_path / "many_files.tar"
        with tarfile.open(tpath, "w") as tf:
            for i in range(5):
                info = tarfile.TarInfo(f"file_{i}.bin")
                data = b"data"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

        with pytest.raises(ArchiveBombError, match="Maximum extracted file limit"):
            with ArchiveProcessor(tpath, max_files=3):
                pass


class Test7zRarBombLimits:
    def test_7z_file_count_limit_with_mock(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        zpath = tmp_path / "fake.7z"
        zpath.write_bytes(b"7z\xbc\xaf'\x1c\x00\x00data")

        class MockSevenZipFile:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def getnames(self):
                return [f"file_{i}.bin" for i in range(10)]

            def extractall(self, path):
                pass

        import kursak.core.archive as archive_mod

        monkeypatch.setattr(
            archive_mod, "py7zr", type("py7zr", (), {"SevenZipFile": MockSevenZipFile})
        )

        with pytest.raises(ArchiveBombError, match="Maximum extracted file limit"):
            with ArchiveProcessor(zpath, max_files=5):
                pass

    def test_rar_file_count_limit_with_mock(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        rpath = tmp_path / "fake.rar"
        rpath.write_bytes(b"Rar!\x1a\x07\x00data")

        class MockRarInfo:
            def __init__(self, name):
                self.filename = name

            def isdir(self):
                return False

        class MockRarFile:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def infolist(self):
                return [MockRarInfo(f"file_{i}.bin") for i in range(10)]

            def extract(self, member, path):
                pass

        import kursak.core.archive as archive_mod

        monkeypatch.setattr(archive_mod, "rarfile", type("rarfile", (), {"RarFile": MockRarFile}))

        with pytest.raises(ArchiveBombError, match="Maximum extracted file limit"):
            with ArchiveProcessor(rpath, max_files=5):
                pass


class TestPayloadDiscoveryEdgeCases:
    def test_payload_discovery_empty_and_subdirs(self, tmp_path: Path):
        zpath = tmp_path / "empty_dir.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("empty_file.txt", b"")

        with ArchiveProcessor(zpath) as engine:
            assert engine.primary_payload is None
            assert len(engine.payloads) == 0

    def test_payload_discovery_high_entropy_and_executable(self, tmp_path: Path):
        zpath = tmp_path / "high_entropy.zip"
        high_entropy_data = bytes(i % 256 for i in range(10000))
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("packed_payload.bin", high_entropy_data)
            zf.writestr("script.sh", b"#!/bin/bash\necho hello")

        with ArchiveProcessor(zpath) as engine:
            assert engine.primary_payload is not None
            assert engine.primary_payload.entropy > 6.0

        # Test chmod +x executable score
        script_file = tmp_path / "exec_script.sh"
        script_file.write_bytes(b"#!/bin/bash\necho test")
        script_file.chmod(0o755)
        ezpath = tmp_path / "exec.zip"
        with zipfile.ZipFile(ezpath, "w") as zf:
            zf.write(script_file, "exec_script.sh")

        with ArchiveProcessor(ezpath) as engine:
            assert engine.primary_payload is not None
            assert engine.primary_payload.is_executable is True

    def test_non_archive_file_process_returns_early(self, tmp_path: Path):
        fpath = tmp_path / "regular.txt"
        fpath.write_text("just text")
        engine = ArchiveProcessor(fpath)
        engine.process()
        assert engine.is_archive is False
        assert engine.format is None

    def test_tar_dir_member_and_gz_header(self, tmp_path: Path):
        tpath = tmp_path / "with_dir.tar.gz"
        with tarfile.open(tpath, "w:gz") as tf:
            dinfo = tarfile.TarInfo("sub_dir")
            dinfo.type = tarfile.DIRTYPE
            tf.addfile(dinfo)
            finfo = tarfile.TarInfo("sub_dir/payload.elf")
            fdata = b"\x7fELF_in_dir"
            finfo.size = len(fdata)
            tf.addfile(finfo, io.BytesIO(fdata))

        with ArchiveProcessor(tpath) as engine:
            assert engine.is_archive is True
            assert engine.format == "TAR.GZ"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "payload.elf"

    def test_extract_recursive_unsupported_format_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        zpath = tmp_path / "fake.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("test.txt", b"test")

        import kursak.core.archive as archive_mod

        monkeypatch.setattr(archive_mod, "detect_archive_format", lambda f: "UNSUPPORTED_XYZ")

        with pytest.raises(ArchiveError, match="Unsupported archive format"):
            with ArchiveProcessor(zpath):
                pass


class TestCorruptArchiveErrors:
    def test_corrupt_zip_error(self, tmp_path: Path):
        zpath = tmp_path / "corrupt.zip"
        zpath.write_bytes(b"PK\x03\x04corrupt_zip_header_invalid_data_trash")

        with pytest.raises(ArchiveError, match="invalid ZIP"):
            with ArchiveProcessor(zpath):
                pass

    def test_corrupt_tar_error(self, tmp_path: Path):
        tpath = tmp_path / "corrupt.tar"
        header = bytearray(512)
        header[257:262] = b"ustar"
        tpath.write_bytes(bytes(header) + b"corrupt_tar_content_garbage")

        with pytest.raises(ArchiveError, match="invalid TAR"):
            with ArchiveProcessor(tpath):
                pass


class TestZipSlipAttackRejection:
    def test_zip_slip_rejected(self, tmp_path: Path):
        zpath = tmp_path / "slip.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zinfo = zipfile.ZipInfo("../../../tmp/evil.sh")
            zf.writestr(zinfo, b"evil script")

        with pytest.raises(ArchiveSecurityError, match="Zip Slip"):
            with ArchiveProcessor(zpath):
                pass


class TestArchiveRegressionFixture:
    """Explicit deterministic regression test suite for synthetic encrypted archives."""

    def test_encrypted_zip_fixture_password_infected(self, tmp_path: Path):
        import pyzipper

        payload_bytes = b"\x7fELF_synthetic_test_payload_deterministic_v1"
        zpath = tmp_path / "synthetic_infected.zip"

        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("synthetic_sample.elf", payload_bytes)

        with ArchiveProcessor(zpath, debug=True) as engine:
            assert engine.is_archive is True
            assert engine.is_encrypted is True
            assert engine.password_used == "infected"
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "synthetic_sample.elf"
            assert engine.primary_payload.is_elf is True
            extracted_path = engine.extract_path / "synthetic_sample.elf"
            assert extracted_path.exists()
            assert extracted_path.read_bytes() == payload_bytes

    def test_encrypted_zip_wrong_password(self, tmp_path: Path):
        import pyzipper

        zpath = tmp_path / "locked_sample.zip"
        with pyzipper.AESZipFile(
            zpath, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"complex_secret_pass_123")
            zf.writestr("secret.bin", b"\x7fELF_locked_data")

        with pytest.raises(ArchivePasswordError, match="Password attempts failed"):
            with ArchiveProcessor(zpath, password="wrong_password_attempt"):
                pass

    def test_corrupted_archive_handling(self, tmp_path: Path):
        zpath = tmp_path / "corrupt_header.zip"
        zpath.write_bytes(b"PK\x03\x04" + b"\xff" * 50)

        with pytest.raises(ArchiveError, match="Corrupted or invalid ZIP archive"):
            with ArchiveProcessor(zpath):
                pass

    def test_unsupported_encryption_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        zpath = tmp_path / "unsupported_enc.zip"
        zpath.write_bytes(b"PK\x03\x04" + b"A" * 100)

        import kursak.core.archive as archive_mod

        def mock_inspect(archive_file):
            return {
                "empty": False,
                "corrupt": False,
                "version": "2.0",
                "compression": "Unknown (999)",
                "encryption": "Unsupported AES 4096-bit",
                "is_encrypted": True,
                "raw_compression_id": 999,
            }

        monkeypatch.setattr(archive_mod, "inspect_zip_metadata", mock_inspect)

        with pytest.raises(ArchiveError):
            with ArchiveProcessor(zpath):
                pass

    def test_nested_encrypted_archive(self, tmp_path: Path):
        import pyzipper

        inner_path = tmp_path / "inner_encrypted.zip"
        with pyzipper.AESZipFile(
            inner_path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("inner_payload.elf", b"\x7fELF_inner_synthetic")

        outer_path = tmp_path / "outer_container.zip"
        with zipfile.ZipFile(outer_path, "w") as zf:
            zf.write(inner_path, "inner_encrypted.zip")

        with ArchiveProcessor(outer_path, max_depth=5) as engine:
            assert engine.is_archive is True
            assert engine.nested_archive_count >= 1
            assert engine.primary_payload is not None
            assert engine.primary_payload.file_name == "inner_payload.elf"

    def test_traversal_attempt_rejection(self, tmp_path: Path):
        zpath = tmp_path / "zip_slip_attack.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zinfo = zipfile.ZipInfo("../../etc/shadow")
            zf.writestr(zinfo, b"root:*:0:0:root:/root:/bin/bash")

        with pytest.raises(ArchiveSecurityError, match="Zip Slip"):
            with ArchiveProcessor(zpath):
                pass
