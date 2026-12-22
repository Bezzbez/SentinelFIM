"""Tests for src/core/hashing.py."""

import hashlib
import io

import pytest

from src.core.hashing import sha256_stream


def test_empty_input_matches_known_answer():
    expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert sha256_stream(io.BytesIO(b"")) == expected


@pytest.mark.parametrize("size", [1, 7, 8, 9, 100])
def test_digest_does_not_depend_on_chunk_boundaries(size):
    content = bytes(range(size))
    assert sha256_stream(io.BytesIO(content), chunk_size=8) == hashlib.sha256(content).hexdigest()


def test_never_reads_more_than_one_chunk_at_a_time():
    requested = []

    class RecordingStream(io.BytesIO):
        def read(self, size=-1):
            requested.append(size)
            return super().read(size)

    sha256_stream(RecordingStream(b"x" * 20), chunk_size=8)
    assert set(requested) == {8}


@pytest.mark.parametrize("chunk_size", [0, -1])
def test_rejects_invalid_chunk_size(chunk_size):
    with pytest.raises(ValueError):
        sha256_stream(io.BytesIO(b"x"), chunk_size=chunk_size)
