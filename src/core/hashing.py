"""Compute SHA-256 digests by reading files in chunks."""

import hashlib
from typing import BinaryIO

# Allocating a larger buffer for every file makes scans of small files much slower,
# without making large files faster.
CHUNK_SIZE = 256 * 1024


def sha256_stream(stream: BinaryIO, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the hexadecimal SHA-256 digest of an open binary stream.

    Only one chunk is held in memory at a time, whatever the file size.
    """
    if chunk_size <= 0:
        # read(-1) would load the whole file and read(0) would hash nothing.
        raise ValueError("chunk_size must be positive")
    digest = hashlib.sha256()
    while chunk := stream.read(chunk_size):
        digest.update(chunk)
    return digest.hexdigest()
