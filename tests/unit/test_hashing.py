"""Tests for kursak.core.hashing — chunk-based cryptographic hashing."""

import hashlib
from pathlib import Path

import pytest

from kursak.core.hashing import compute_hashes
from kursak.core.exceptions import FileAccessError


class TestComputeHashes:
    """Core hash computation tests."""

    def test_sha256_length(self, sample_text: Path):
        res = compute_hashes(sample_text)
        assert len(res.sha256) == 64

    def test_md5_length(self, sample_text: Path):
        res = compute_hashes(sample_text)
        assert len(res.md5) == 32

    def test_sha1_length(self, sample_text: Path):
        res = compute_hashes(sample_text)
        assert len(res.sha1) == 40

    def test_known_hash_value(self, tmp_path: Path):
        p = tmp_path / "known.txt"
        p.write_bytes(b"kursak-test")
        res = compute_hashes(p)
        expected = hashlib.sha256(b"kursak-test").hexdigest()
        assert res.sha256 == expected

    def test_md5_known_value(self, tmp_path: Path):
        p = tmp_path / "md5test.txt"
        p.write_bytes(b"kursak-test")
        res = compute_hashes(p)
        expected = hashlib.md5(b"kursak-test", usedforsecurity=False).hexdigest()
        assert res.md5 == expected

    def test_sha512_disabled_by_default(self, sample_text: Path):
        res = compute_hashes(sample_text)
        assert res.sha512 is None

    def test_sha512_enabled(self, sample_text: Path):
        res = compute_hashes(sample_text)
        assert res.sha512 is None
        res2 = compute_hashes(sample_text, include_sha512=True)
        assert res2.sha512 is not None
        assert len(res2.sha512) == 128

    def test_deterministic(self, sample_text: Path):
        r1 = compute_hashes(sample_text)
        r2 = compute_hashes(sample_text)
        assert r1.sha256 == r2.sha256
        assert r1.md5 == r2.md5

    def test_different_content_different_hash(self, tmp_path: Path):
        a = tmp_path / "a.bin"
        b = tmp_path / "b.bin"
        a.write_bytes(b"aaa")
        b.write_bytes(b"bbb")
        assert compute_hashes(a).sha256 != compute_hashes(b).sha256

    def test_nonexistent_file_raises(self, tmp_path: Path):
        with pytest.raises(FileAccessError):
            compute_hashes(tmp_path / "no_such_file")

    def test_directory_raises(self, tmp_path: Path):
        with pytest.raises(FileAccessError):
            compute_hashes(tmp_path)

    def test_small_chunk_size(self, sample_text: Path):
        """Hash result should be identical regardless of chunk size."""
        r1 = compute_hashes(sample_text, chunk_size=8)
        r2 = compute_hashes(sample_text, chunk_size=1024 * 1024)
        assert r1.sha256 == r2.sha256
