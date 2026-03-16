"""
wgs_parser.py

Parsers for Microsoft WGS/XGP save container structures, based on the public tooling
patterns used by:
- Z1ni/XGP-save-extractor
- brodrigz/XgpSaveTools

What this module provides:
- Parse `containers.index` in a WGS user folder to enumerate container slots.
- For a chosen slot, parse `container.<n>` inside the slot folder to enumerate file entries.
- Resolve the underlying blob file path (GUID-named file) that contains the actual save data.

Important:
- These parsers do NOT interpret the internal game-specific blob format. Many games wrap
  their save payload in a header/trailer with per-blob hashes/signatures. Scavenger handles
  that by letting the caller splice bytes at user-provided offsets.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional


class WgsFormatError(RuntimeError):
    pass


class WgsNotFoundError(RuntimeError):
    pass


_I32 = struct.Struct("<i")
_U64 = struct.Struct("<Q")
_U8 = struct.Struct("<B")


FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _read_i32(f) -> int:
    b = f.read(4)
    if len(b) != 4:
        raise WgsFormatError("Unexpected EOF reading int32.")
    return _I32.unpack(b)[0]


def _read_u64(f) -> int:
    b = f.read(8)
    if len(b) != 8:
        raise WgsFormatError("Unexpected EOF reading uint64.")
    return _U64.unpack(b)[0]


def _read_u8(f) -> int:
    b = f.read(1)
    if len(b) != 1:
        raise WgsFormatError("Unexpected EOF reading uint8.")
    return _U8.unpack(b)[0]


def read_utf16le_string(f, *, fixed_chars: Optional[int] = None) -> str:
    """
    WGS strings are UTF-16LE.
    - If fixed_chars is None: the string is prefixed by a 4-byte int32 character length.
    - If fixed_chars is provided: read exactly fixed_chars UTF-16 code units (2 bytes each).
    """
    if fixed_chars is None:
        char_len = _read_i32(f)
    else:
        char_len = int(fixed_chars)

    raw = f.read(char_len * 2)
    if len(raw) != char_len * 2:
        raise WgsFormatError("Unexpected EOF reading UTF-16LE string.")

    # Trailing NUL padding is common in fixed-size fields.
    return raw.decode("utf-16-le", errors="strict").rstrip("\0")


def read_filetime_utc(f) -> datetime:
    """
    Convert Windows FILETIME (100ns since 1601-01-01) to a timezone-aware datetime.
    """
    ft = _read_u64(f)
    seconds = ft / 10_000_000
    return FILETIME_EPOCH + timedelta(seconds=seconds)


@dataclass(frozen=True)
class ContainerSlot:
    name: str
    container_num: int
    folder_guid: uuid.UUID
    created_at: datetime

    @property
    def folder_name(self) -> str:
        return self.folder_guid.hex.upper()


@dataclass(frozen=True)
class ContainersIndex:
    store_package: str
    slots: list[ContainerSlot]

    @classmethod
    def parse(cls, wgs_user_dir: Path) -> "ContainersIndex":
        idx_path = wgs_user_dir / "containers.index"
        if not idx_path.is_file():
            raise WgsNotFoundError(f"Missing containers.index at: {idx_path}")

        with idx_path.open("rb") as f:
            # 4-byte unknown header
            if len(f.read(4)) != 4:
                raise WgsFormatError("containers.index too small.")

            slot_count = _read_i32(f)

            # Package display name (often console-only; may be empty)
            _ = read_utf16le_string(f)
            # Store package name is like "SomePkgName!App", we keep the part before "!"
            store_pkg = read_utf16le_string(f).split("!")[0]

            _ = read_filetime_utc(f)  # creation date
            if len(f.read(4)) != 4:
                raise WgsFormatError("Unexpected EOF reading containers.index unknown field.")
            _ = read_utf16le_string(f)  # unknown
            if len(f.read(8)) != 8:
                raise WgsFormatError("Unexpected EOF reading containers.index unknown field.")

            slots: list[ContainerSlot] = []
            for _i in range(slot_count):
                container_name = read_utf16le_string(f)
                _ = read_utf16le_string(f)  # duplicate filename
                _ = read_utf16le_string(f)  # unknown quoted hex number
                container_num = _read_u8(f)
                if len(f.read(4)) != 4:
                    raise WgsFormatError("Unexpected EOF reading containers.index slot unknown field.")
                folder_guid = uuid.UUID(bytes_le=f.read(16))
                created_at = read_filetime_utc(f)
                if len(f.read(16)) != 16:
                    raise WgsFormatError("Unexpected EOF reading containers.index slot unknown field.")

                slots.append(
                    ContainerSlot(
                        name=container_name,
                        container_num=int(container_num),
                        folder_guid=folder_guid,
                        created_at=created_at,
                    )
                )

        return cls(store_package=store_pkg, slots=slots)


@dataclass(frozen=True)
class ContainerFileEntry:
    name: str
    guid1: uuid.UUID
    guid2: uuid.UUID
    chosen_path: Path


def parse_container_blob_index(container_folder: Path, *, container_num: int) -> list[ContainerFileEntry]:
    """
    Parse the `container.<n>` file and resolve GUID-named blob files referenced by it.
    """
    blob_path = container_folder / f"container.{int(container_num)}"
    if not blob_path.is_file():
        raise WgsNotFoundError(f"Missing container blob index: {blob_path}")

    results: list[ContainerFileEntry] = []
    with blob_path.open("rb") as f:
        if len(f.read(4)) != 4:
            raise WgsFormatError("container.<n> too small.")
        file_count = _read_i32(f)

        for _i in range(file_count):
            file_name = read_utf16le_string(f, fixed_chars=64)
            g1 = uuid.UUID(bytes_le=f.read(16))
            g2 = uuid.UUID(bytes_le=f.read(16))

            p1 = container_folder / g1.hex.upper()
            p2 = container_folder / g2.hex.upper()

            chosen: Optional[Path]
            if g1 == g2:
                chosen = p1
            else:
                p1_exists = p1.is_file()
                p2_exists = p2.is_file()
                if p1_exists and not p2_exists:
                    chosen = p1
                elif p2_exists and not p1_exists:
                    chosen = p2
                elif p1_exists and p2_exists:
                    # Ambiguous, but consistent with the upstream tools: refuse to guess.
                    raise WgsFormatError(
                        f"Ambiguous GUID files for entry '{file_name}': both {p1.name} and {p2.name} exist."
                    )
                else:
                    raise WgsNotFoundError(
                        f"Missing GUID blob file for entry '{file_name}': neither {p1.name} nor {p2.name} exists."
                    )

            results.append(ContainerFileEntry(name=file_name, guid1=g1, guid2=g2, chosen_path=chosen))

    return results


def resolve_blob_path(
    wgs_user_dir: Path,
    *,
    container_num: int,
    file_name: str,
) -> ContainerFileEntry:
    """
    Find a blob file entry by container number + file name.
    """
    idx = ContainersIndex.parse(wgs_user_dir)
    slot = next((s for s in idx.slots if s.container_num == int(container_num)), None)
    if slot is None:
        raise WgsNotFoundError(f"Container number {container_num} not found in containers.index.")

    container_folder = wgs_user_dir / slot.folder_name
    if not container_folder.is_dir():
        raise WgsNotFoundError(f"Container folder missing: {container_folder}")

    entries = parse_container_blob_index(container_folder, container_num=slot.container_num)

    # Prefer exact match; fallback to case-insensitive match to reduce friction.
    exact = next((e for e in entries if e.name == file_name), None)
    if exact is not None:
        return exact
    ci = next((e for e in entries if e.name.lower() == file_name.lower()), None)
    if ci is not None:
        return ci

    available = ", ".join(sorted({e.name for e in entries}))
    raise WgsNotFoundError(
        f"File name '{file_name}' not found in container.{slot.container_num}. Available: {available}"
    )

