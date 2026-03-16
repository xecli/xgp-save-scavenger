"""
file_splice.py

Small, format-agnostic helpers for extracting/splicing a byte range inside a file.

This is used by the WGS workflow to replace only the payload portion of a blob file
while preserving surrounding header/trailer bytes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


class SpliceError(RuntimeError):
    pass


class NotFoundError(SpliceError):
    pass


class RangeError(SpliceError):
    pass


class PayloadSizeError(SpliceError):
    pass


@dataclass(frozen=True)
class SpliceResult:
    original_region: bytes
    pad_len: int


def read_exact(path: Path, *, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0:
        raise ValueError("offset and size must be >= 0.")
    try:
        with path.open("rb") as f:
            f.seek(offset)
            data = f.read(size)
    except FileNotFoundError as exc:
        raise NotFoundError(f"Missing file: {path}") from exc

    if len(data) != size:
        raise RangeError(
            f"Short read from {path}: expected {size} bytes at offset {offset}, got {len(data)}."
        )
    return data


def splice_region_in_place(
    path: Path,
    *,
    offset: int,
    old_size: int,
    new_bytes: bytes,
    pad_byte: int = 0x00,
) -> SpliceResult:
    """
    In-place replacement of a fixed-size region:
    - Writes `new_bytes` starting at `offset`
    - If `len(new_bytes) < old_size`, pads the remainder with `pad_byte`
    - If `len(new_bytes) > old_size`, aborts (does not write)

    Returns the original region (length old_size) so callers can rollback if needed.
    """
    if offset < 0 or old_size < 0:
        raise ValueError("offset and old_size must be >= 0.")
    if not (0 <= pad_byte <= 255):
        raise ValueError("pad_byte must be 0..255.")
    if len(new_bytes) > old_size:
        raise PayloadSizeError(
            f"New data ({len(new_bytes)} bytes) is larger than the reserved region ({old_size} bytes)."
        )

    original = read_exact(path, offset=offset, size=old_size)

    pad_len = old_size - len(new_bytes)
    padding = bytes([pad_byte]) * pad_len

    try:
        with path.open("r+b") as f:
            f.seek(offset)
            f.write(new_bytes)
            if pad_len:
                f.write(padding)
            f.flush()
            os.fsync(f.fileno())
    except FileNotFoundError as exc:
        raise NotFoundError(f"Missing file: {path}") from exc
    except Exception:
        # Best-effort restore to the original bytes in case of a partial write.
        try:
            with path.open("r+b") as f:
                f.seek(offset)
                f.write(original)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            pass
        raise

    return SpliceResult(original_region=original, pad_len=pad_len)


def restore_region_in_place(path: Path, *, offset: int, region: bytes) -> None:
    with path.open("r+b") as f:
        f.seek(offset)
        f.write(region)
        f.flush()
        os.fsync(f.fileno())


def write_exact_at(path: Path, *, offset: int, data: bytes) -> None:
    """
    Write bytes at an exact file offset (in-place), fsyncing afterwards.
    """
    if offset < 0:
        raise ValueError("offset must be >= 0.")
    with path.open("r+b") as f:
        f.seek(offset)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def atomic_write_bytes(path: Path, content: bytes, *, tmp_dir: Optional[Path] = None) -> None:
    """
    Atomic file replace (write temp + os.replace).
    """
    import tempfile

    if tmp_dir is None:
        tmp_dir = path.parent

    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(tmp_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except Exception:
            pass


@dataclass(frozen=True)
class FileTimes:
    """
    Best-effort time preservation on Windows via os.utime (atime/mtime).
    Creation time is not preserved via the stdlib.
    """

    atime_ns: int
    mtime_ns: int


def get_file_times(path: Path) -> FileTimes:
    st = path.stat()
    return FileTimes(atime_ns=st.st_atime_ns, mtime_ns=st.st_mtime_ns)


def set_file_times(path: Path, times: FileTimes) -> None:
    os.utime(path, ns=(times.atime_ns, times.mtime_ns))
