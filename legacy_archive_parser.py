"""
legacy_archive_parser.py

Binary parsing/writing helpers for the proprietary archive format used in this project.

File types covered:

1) archive.index
   - Checksum: 32 bytes at offset 0x40; covers bytes from 0x60..EOF
   - Entries: fixed 48-byte structs starting at offset 0x60
     Layout (little-endian):
       object_id     16 bytes  (UUID bytes)
       timestamp     uint64
       version_num   uint64
       object_size   uint64     (payload size in bytes)
       object_offset uint64     (payload offset in the data.<n> file)

2) data.<n>
   - Contains one or more objects: [64B header][64B signature][payload...]
   - This tool never edits the header/signature. It only overwrites the payload bytes
     starting at `object_offset` for `object_size` bytes (padding with NUL if needed).

Important assumption (driven by the original prompt spec, NOT WGS):
- `object_offset` in archive.index points to the *payload start* within data.<n>.
- `object_size` is the payload length.
"""

from __future__ import annotations

import os
import re
import struct
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from hash_utils import apply_index_checksum


INDEX_ENTRY_START = 0x60
INDEX_ENTRY_SIZE = 48

# 16s = raw UUID bytes (big-endian RFC 4122 byte order), then 4 uint64s little-endian
_INDEX_ENTRY_STRUCT = struct.Struct("<16sQQQQ")


class ArchiveFormatError(RuntimeError):
    pass


class NotFoundError(RuntimeError):
    pass


class PayloadSizeError(RuntimeError):
    pass


@dataclass
class IndexEntry:
    object_id: uuid.UUID
    timestamp: int
    version_num: int
    object_size: int
    object_offset: int

    # Byte offset of this entry within archive.index for in-place edits.
    entry_offset: int

    @classmethod
    def parse_from(cls, entry_bytes: bytes, *, entry_offset: int) -> "IndexEntry":
        if len(entry_bytes) != INDEX_ENTRY_SIZE:
            raise ArchiveFormatError(f"Index entry must be {INDEX_ENTRY_SIZE} bytes; got {len(entry_bytes)}.")

        raw_uuid, timestamp, version_num, object_size, object_offset = _INDEX_ENTRY_STRUCT.unpack(entry_bytes)
        try:
            object_id = uuid.UUID(bytes=raw_uuid)
        except Exception as exc:
            raise ArchiveFormatError("Invalid UUID bytes in index entry.") from exc

        return cls(
            object_id=object_id,
            timestamp=int(timestamp),
            version_num=int(version_num),
            object_size=int(object_size),
            object_offset=int(object_offset),
            entry_offset=entry_offset,
        )

    def to_bytes(self) -> bytes:
        return _INDEX_ENTRY_STRUCT.pack(
            self.object_id.bytes,
            int(self.timestamp),
            int(self.version_num),
            int(self.object_size),
            int(self.object_offset),
        )


class ArchiveIndex:
    """
    Loads archive.index into memory, supports entry updates, and writes it back with a fresh checksum.
    """

    def __init__(self, path: Path, raw: bytes, entries: list[IndexEntry]):
        self.path = path
        self._raw = raw
        self.entries = entries

    @classmethod
    def load(cls, path: Path) -> "ArchiveIndex":
        try:
            raw = path.read_bytes()
        except FileNotFoundError as exc:
            raise NotFoundError(f"Missing archive.index at: {path}") from exc

        if len(raw) < INDEX_ENTRY_START:
            raise ArchiveFormatError(f"archive.index too small ({len(raw)} bytes); expected >= {INDEX_ENTRY_START}.")

        entries_region = raw[INDEX_ENTRY_START:]
        if len(entries_region) % INDEX_ENTRY_SIZE != 0:
            raise ArchiveFormatError(
                f"archive.index entries region size ({len(entries_region)}) is not a multiple of {INDEX_ENTRY_SIZE}."
            )

        entries: list[IndexEntry] = []
        for i in range(0, len(entries_region), INDEX_ENTRY_SIZE):
            entry_offset = INDEX_ENTRY_START + i
            entry_bytes = entries_region[i : i + INDEX_ENTRY_SIZE]
            entries.append(IndexEntry.parse_from(entry_bytes, entry_offset=entry_offset))

        return cls(path=path, raw=raw, entries=entries)

    def find(self, object_id: uuid.UUID) -> IndexEntry:
        for entry in self.entries:
            if entry.object_id == object_id:
                return entry
        raise NotFoundError(f"Object id not found in archive.index: {object_id}")

    def update_entry_for_payload(self, entry: IndexEntry, *, new_payload_size: int, now: Optional[int] = None) -> None:
        """
        Mutate the in-memory entry fields per the workflow:
        - timestamp = now (Unix epoch seconds)
        - version_num += 1
        - object_size = new_payload_size
        """
        if new_payload_size < 0:
            raise ValueError("new_payload_size must be >= 0.")

        if now is None:
            now = int(time.time())

        entry.timestamp = int(now)
        entry.version_num = int(entry.version_num) + 1
        entry.object_size = int(new_payload_size)

    def _apply_entry_updates(self) -> bytes:
        """
        Return raw index bytes with updated entries written into their original offsets.
        """
        mutated = bytearray(self._raw)
        for entry in self.entries:
            start = entry.entry_offset
            end = start + INDEX_ENTRY_SIZE
            if end > len(mutated):
                raise ArchiveFormatError("Index entry offset points past EOF; archive.index appears corrupt.")
            mutated[start:end] = entry.to_bytes()
        return bytes(mutated)

    def build_bytes_with_fresh_checksum(self) -> bytes:
        """
        Apply entry mutations and then update the header checksum at offset 0x40.
        """
        updated = self._apply_entry_updates()
        return apply_index_checksum(updated)


_DATA_FILE_RE = re.compile(r"^data\.(\d+)$", re.IGNORECASE)


def iter_data_files(archive_dir: Path) -> Iterable[Path]:
    """
    Yield data.<n> files sorted by numeric suffix.
    """
    candidates: list[tuple[int, Path]] = []
    for child in archive_dir.iterdir():
        if not child.is_file():
            continue
        m = _DATA_FILE_RE.match(child.name)
        if not m:
            continue
        candidates.append((int(m.group(1)), child))
    for _, path in sorted(candidates, key=lambda t: t[0]):
        yield path


def locate_data_file_for_entry(archive_dir: Path, entry: IndexEntry) -> Path:
    """
    Find the data.<n> file that can contain the referenced payload range.

    Since archive.index does not include an explicit data file id, we locate the
    first `data.<n>` whose size is large enough to cover:
      [entry.object_offset, entry.object_offset + entry.object_size)
    """
    if entry.object_offset < 0 or entry.object_size < 0:
        raise ArchiveFormatError("Negative offsets/sizes in archive.index are invalid.")

    required_end = entry.object_offset + entry.object_size

    found: Optional[Path] = None
    for path in iter_data_files(archive_dir):
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            continue
        if size >= required_end:
            found = path
            break

    if found is None:
        raise NotFoundError(
            f"Could not locate a data.<n> file that covers payload range "
            f"[{entry.object_offset}, {required_end})."
        )
    return found


def read_payload(data_path: Path, *, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0:
        raise ValueError("offset and size must be >= 0.")
    try:
        with data_path.open("rb") as f:
            f.seek(offset)
            data = f.read(size)
    except FileNotFoundError as exc:
        raise NotFoundError(f"Missing data file: {data_path}") from exc

    if len(data) != size:
        raise ArchiveFormatError(
            f"Short read extracting payload from {data_path}: expected {size} bytes at offset {offset}, got {len(data)}."
        )
    return data


def splice_payload_in_place(
    data_path: Path,
    *,
    offset: int,
    old_size: int,
    new_payload: bytes,
) -> bytes:
    """
    Overwrite an existing payload in-place:
    - Writes `new_payload` starting at `offset`.
    - If new_payload is smaller than old_size, pads the remainder with NUL bytes.
    - If new_payload is larger than old_size, raises PayloadSizeError.

    Returns the original payload bytes (length old_size) so the caller can restore if needed.
    """
    if offset < 0 or old_size < 0:
        raise ValueError("offset and old_size must be >= 0.")
    if len(new_payload) > old_size:
        raise PayloadSizeError(
            f"New payload ({len(new_payload)} bytes) is larger than the reserved payload space ({old_size} bytes)."
        )

    original = read_payload(data_path, offset=offset, size=old_size)

    pad_len = old_size - len(new_payload)
    padding = b"\x00" * pad_len

    try:
        with data_path.open("r+b") as f:
            f.seek(offset)
            f.write(new_payload)
            if pad_len:
                f.write(padding)
            f.flush()
            os.fsync(f.fileno())
    except FileNotFoundError as exc:
        raise NotFoundError(f"Missing data file: {data_path}") from exc
    except Exception:
        # Best-effort restore to the original bytes in case of a partial write.
        try:
            with data_path.open("r+b") as f:
                f.seek(offset)
                f.write(original)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            pass
        raise

    return original


def restore_payload_in_place(data_path: Path, *, offset: int, payload: bytes) -> None:
    """
    Best-effort payload restore. Intended for rollback when index write fails after splicing.
    """
    with data_path.open("r+b") as f:
        f.seek(offset)
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
