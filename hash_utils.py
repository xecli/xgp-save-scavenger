"""
hash_utils.py

Blake2b checksum utilities.

Spec summary (project-specific):
- The checksum is 32 bytes stored at offset 0x40 in the index header.
- The checksum covers bytes from offset 0x60 to EOF.
- Use a keyed Blake2b with a placeholder key: b'archive_integrity_salt'.

Implementation note:
We use `cryptography` (allowed by the requirements) instead of `hashlib`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


INDEX_CHECKSUM_OFFSET = 0x40
INDEX_CHECKSUM_SIZE = 32
INDEX_HASH_START = 0x60


@dataclass(frozen=True)
class HashSpec:
    digest_size: int = 32
    key: bytes = b"archive_integrity_salt"


class HashingUnavailableError(RuntimeError):
    pass


def _new_blake2b_hasher(*, digest_size: int, key: bytes | None = None):
    try:
        from cryptography.hazmat.primitives import hashes
    except Exception as exc:  # pragma: no cover
        raise HashingUnavailableError(
            "cryptography is required for Blake2b hashing. Install with: pip install cryptography"
        ) from exc

    if key is None:
        return hashes.Hash(hashes.BLAKE2b(digest_size))
    return hashes.Hash(hashes.BLAKE2b(digest_size, key=key))


def blake2b_32_keyed(data: bytes, *, key: bytes) -> bytes:
    """
    Compute a 32-byte keyed Blake2b digest using `cryptography`.
    """
    hasher = _new_blake2b_hasher(digest_size=32, key=key)
    hasher.update(data)
    return hasher.finalize()


def blake2b_32(data: bytes) -> bytes:
    """
    Compute a 32-byte *unkeyed* Blake2b digest using `cryptography`.
    """
    hasher = _new_blake2b_hasher(digest_size=32)
    hasher.update(data)
    return hasher.finalize()


def blake2b_32_file(
    path: Path,
    *,
    key: bytes | None = None,
    exclude_tail: int = 0,
    chunk_size: int = 1024 * 1024,
) -> bytes:
    """
    Compute Blake2b-32 over a file, optionally excluding the last N bytes.

    Intended for "trailing digest" blob formats where the last 32 bytes store a digest
    over the preceding bytes.
    """
    if exclude_tail < 0:
        raise ValueError("exclude_tail must be >= 0.")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be > 0.")

    size = path.stat().st_size
    if exclude_tail > size:
        raise ValueError(f"exclude_tail ({exclude_tail}) exceeds file size ({size}).")

    to_hash = size - exclude_tail
    hasher = _new_blake2b_hasher(digest_size=32, key=key)

    with path.open("rb") as f:
        remaining = to_hash
        while remaining:
            n = chunk_size if remaining > chunk_size else remaining
            chunk = f.read(n)
            if not chunk:
                raise IOError("Unexpected EOF while hashing file.")
            hasher.update(chunk)
            remaining -= len(chunk)

    return hasher.finalize()


def compute_index_checksum(index_bytes: bytes, *, spec: HashSpec = HashSpec()) -> bytes:
    """
    Compute the checksum for an archive.index blob.

    The digest covers bytes from INDEX_HASH_START to EOF.
    """
    if len(index_bytes) < INDEX_HASH_START:
        raise ValueError(f"archive.index too small ({len(index_bytes)} bytes); need at least {INDEX_HASH_START}.")
    return blake2b_32_keyed(index_bytes[INDEX_HASH_START:], key=spec.key)


def apply_index_checksum(index_bytes: bytes, *, spec: HashSpec = HashSpec()) -> bytes:
    """
    Return a new archive.index blob with the checksum updated at offset 0x40.
    """
    if len(index_bytes) < INDEX_CHECKSUM_OFFSET + INDEX_CHECKSUM_SIZE:
        raise ValueError(
            f"archive.index too small ({len(index_bytes)} bytes); cannot write checksum at 0x40."
        )

    digest = compute_index_checksum(index_bytes, spec=spec)
    if len(digest) != INDEX_CHECKSUM_SIZE:
        raise AssertionError("Unexpected digest size from Blake2b.")

    mutated = bytearray(index_bytes)
    mutated[INDEX_CHECKSUM_OFFSET : INDEX_CHECKSUM_OFFSET + INDEX_CHECKSUM_SIZE] = digest
    return bytes(mutated)
