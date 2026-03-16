from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path


# Make `import wgs_parser` resolve from the Scavenger folder when running from repo root.
SCAVENGER_DIR = Path(__file__).resolve().parents[1]
if str(SCAVENGER_DIR) not in sys.path:
    sys.path.insert(0, str(SCAVENGER_DIR))

import wgs_parser  # noqa: E402


def _utf16_len_prefixed(s: str) -> bytes:
    data = s.encode("utf-16-le")
    return struct.pack("<i", len(s)) + data


def _utf16_fixed_64(s: str) -> bytes:
    # 64 UTF-16 code units (128 bytes), NUL-padded.
    raw = s.encode("utf-16-le")
    if len(raw) > 128:
        raise ValueError("String too long for fixed 64-char field.")
    return raw + b"\x00" * (128 - len(raw))


def _filetime(dt: datetime) -> int:
    # dt is UTC
    if dt.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    delta = dt - epoch
    # FILETIME is 100ns units
    return int(delta.total_seconds() * 10_000_000)


def _build_containers_index(*, slot_count: int, store_pkg: str, slot_name: str, container_num: int, folder_guid: uuid.UUID) -> bytes:
    now = datetime(2026, 3, 16, tzinfo=timezone.utc)

    b = bytearray()
    b += b"\x00\x00\x00\x00"  # unknown
    b += struct.pack("<i", slot_count)
    b += _utf16_len_prefixed("")  # display name
    b += _utf16_len_prefixed(store_pkg + "!App")
    b += struct.pack("<Q", _filetime(now))
    b += b"\x00\x00\x00\x00"
    b += _utf16_len_prefixed("")  # unknown
    b += b"\x00" * 8

    # One slot
    b += _utf16_len_prefixed(slot_name)
    b += _utf16_len_prefixed(slot_name)  # duplicate
    b += _utf16_len_prefixed("0x0")  # unknown quoted hex
    b += struct.pack("<B", container_num)
    b += b"\x00" * 4
    b += folder_guid.bytes_le
    b += struct.pack("<Q", _filetime(now))
    b += b"\x00" * 16

    return bytes(b)


def _build_container_n(*, file_count: int, file_name: str, g1: uuid.UUID, g2: uuid.UUID) -> bytes:
    b = bytearray()
    b += b"\x04\x00\x00\x00"  # unknown (matches common observed value)
    b += struct.pack("<i", file_count)
    b += _utf16_fixed_64(file_name)
    b += g1.bytes_le
    b += g2.bytes_le
    return bytes(b)


class TestWgsParser(unittest.TestCase):
    def test_parse_minimal_index_and_container(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wgs_dir = Path(td)
            folder_guid = uuid.uuid4()
            (wgs_dir / folder_guid.hex.upper()).mkdir(parents=True)

            (wgs_dir / "containers.index").write_bytes(
                _build_containers_index(
                    slot_count=1,
                    store_pkg="Example.Game",
                    slot_name="MainSlot",
                    container_num=1,
                    folder_guid=folder_guid,
                )
            )

            file_guid = uuid.uuid4()
            file_name = "save.dat"
            container_folder = wgs_dir / folder_guid.hex.upper()
            (container_folder / "container.1").write_bytes(
                _build_container_n(file_count=1, file_name=file_name, g1=file_guid, g2=file_guid)
            )
            blob_path = container_folder / file_guid.hex.upper()
            blob_path.write_bytes(b"X" * 256)

            idx = wgs_parser.ContainersIndex.parse(wgs_dir)
            self.assertEqual(idx.store_package, "Example.Game")
            self.assertEqual(len(idx.slots), 1)
            self.assertEqual(idx.slots[0].container_num, 1)

            entries = wgs_parser.parse_container_blob_index(container_folder, container_num=1)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].name, file_name)
            self.assertEqual(entries[0].chosen_path, blob_path)

            resolved = wgs_parser.resolve_blob_path(wgs_dir, container_num=1, file_name=file_name)
            self.assertEqual(resolved.chosen_path, blob_path)


if __name__ == "__main__":
    unittest.main()

