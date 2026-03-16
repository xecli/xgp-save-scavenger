"""
scavenger.py

WGS/XGP save blob inspection + in-place splicing tool.

Scope (by design):
- Helps you *find* the GUID blob backing a WGS container entry (containers.index + container.<n>).
- Lets you replace a fixed byte range inside that blob (pad with NULs, refuse to grow the reserved region).
- Provides small integrity helpers for a common pattern: a trailing Blake2b-32 digest over file[0:-32].

Non-scope:
- This does not bypass signatures or secret-key MACs when you do not have the key.
- If your title uses ECDSA/HMAC over the edited bytes, cloud/local validation may reject modified blobs.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from file_splice import (
    FileTimes,
    NotFoundError,
    PayloadSizeError,
    RangeError,
    SpliceError,
    get_file_times,
    read_exact,
    set_file_times,
    splice_region_in_place,
)
from hash_utils import HashingUnavailableError, blake2b_32_file
from wgs_parser import (
    ContainersIndex,
    ContainerSlot,
    WgsFormatError,
    WgsNotFoundError,
    parse_container_blob_index,
    resolve_blob_path,
)


def _p(s: str) -> None:
    print(s)


def _e(s: str) -> None:
    print(s, file=sys.stderr)


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--wgs",
        required=True,
        help='Path to a WGS user folder containing "containers.index" (e.g., ...\\SystemAppData\\wgs\\00090000..._...).',
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output (where applicable).")


def _cmd_list(args: argparse.Namespace) -> int:
    wgs_dir = Path(args.wgs).expanduser().resolve()
    idx = ContainersIndex.parse(wgs_dir)

    if args.json:
        out: dict[str, object] = {
            "wgs_dir": str(wgs_dir),
            "store_package": idx.store_package,
            "containers": [],
        }
        containers = []
        for slot in idx.slots:
            container_folder = wgs_dir / slot.folder_name
            try:
                entries = parse_container_blob_index(container_folder, container_num=slot.container_num)
                files = [
                    {"name": e.name, "blob_file": e.chosen_path.name, "blob_path": str(e.chosen_path)}
                    for e in entries
                ]
            except Exception as exc:
                files = []
                containers.append(
                    {
                        "container_num": slot.container_num,
                        "name": slot.name,
                        "folder": slot.folder_name,
                        "error": str(exc),
                        "files": files,
                    }
                )
                continue

            containers.append(
                {
                    "container_num": slot.container_num,
                    "name": slot.name,
                    "folder": slot.folder_name,
                    "files": files,
                }
            )

        out["containers"] = containers
        print(json.dumps(out, indent=2))
        return 0

    _p(f"WGS user dir: {wgs_dir}")
    _p(f"Store package: {idx.store_package}")
    _p("")
    for slot in idx.slots:
        container_folder = wgs_dir / slot.folder_name
        _p(f"Container {slot.container_num}: {slot.name}")
        _p(f"  Folder: {container_folder.name}")
        try:
            entries = parse_container_blob_index(container_folder, container_num=slot.container_num)
        except Exception as exc:
            _p(f"  ERROR reading container.{slot.container_num}: {exc}")
            _p("")
            continue
        for e in entries:
            try:
                size = e.chosen_path.stat().st_size
            except Exception:
                size = -1
            _p(f"  - {e.name} -> {e.chosen_path.name} ({size} bytes)")
        _p("")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    wgs_dir = Path(args.wgs).expanduser().resolve()
    entry = resolve_blob_path(wgs_dir, container_num=int(args.container), file_name=str(args.file_name))
    blob_path = entry.chosen_path
    size = blob_path.stat().st_size

    trailer_ok = None
    if args.verify_trailer_blake2b32 or args.verify_trailer_keyed_blake2b32:
        if size < 32:
            raise RangeError("Blob file too small for 32-byte trailer.")
        key: bytes | None = None
        if args.verify_trailer_keyed_blake2b32:
            if args.hash_key_hex:
                key = bytes.fromhex(str(args.hash_key_hex))
            elif args.hash_key:
                key = str(args.hash_key).encode("utf-8")
            else:
                raise ValueError("--verify-trailer-keyed-blake2b32 requires --hash-key or --hash-key-hex.")

        expected = blake2b_32_file(blob_path, key=key, exclude_tail=32)
        actual = read_exact(blob_path, offset=size - 32, size=32)
        trailer_ok = (actual == expected)

    if args.json:
        print(
            json.dumps(
                {
                    "wgs_dir": str(wgs_dir),
                    "container": int(args.container),
                    "file_name": entry.name,
                    "blob_path": str(blob_path),
                    "blob_size": size,
                    "trailer_blake2b32_valid": trailer_ok,
                },
                indent=2,
            )
        )
        return 0 if (trailer_ok in (None, True)) else 1

    _p(f"blob_file: {blob_path}")
    _p(f"blob_size: {size}")
    if trailer_ok is not None:
        _p(f"trailer_blake2b32_valid: {trailer_ok}")
    return 0 if (trailer_ok in (None, True)) else 1


def _write_tail(path: Path, *, size: int, tail: bytes) -> None:
    if len(tail) > size:
        raise ValueError("tail longer than size")
    with path.open("r+b") as f:
        f.seek(size - len(tail))
        f.write(tail)
        f.flush()
        os.fsync(f.fileno())


def _cmd_splice(args: argparse.Namespace) -> int:
    wgs_dir = Path(args.wgs).expanduser().resolve()
    payload_path = Path(args.payload).expanduser().resolve()
    if not payload_path.is_file():
        raise NotFoundError(f"Missing payload file: {payload_path}")

    entry = resolve_blob_path(wgs_dir, container_num=int(args.container), file_name=str(args.file_name))
    blob_path = entry.chosen_path

    offset = int(args.payload_offset)
    region_size = int(args.payload_size)
    new_payload = payload_path.read_bytes()

    # Validate region existence early (and optionally extract the original region).
    original_region = read_exact(blob_path, offset=offset, size=region_size)

    if args.dry_run:
        _p("DRY RUN: no writes performed")
        _p(f"blob_file: {blob_path}")
        _p(f"splice_offset: {offset}")
        _p(f"reserved_size: {region_size}")
        _p(f"new_payload_size: {len(new_payload)}")
        return 0

    original_times: FileTimes | None = get_file_times(blob_path) if args.preserve_times else None

    if args.backup:
        backup_dir = Path(args.backup_dir).expanduser().resolve() if args.backup_dir else wgs_dir
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_path = backup_dir / (blob_path.name + ".bak")
        shutil.copy2(blob_path, backup_path)

    # Determine whether an unkeyed Blake2b-32 trailer is already valid (for auto mode).
    size = blob_path.stat().st_size
    pre_trailer_ok = None
    if args.auto_rehash_trailer_blake2b32:
        if size < 32:
            raise RangeError("Blob file too small for 32-byte trailer.")
        expected = blake2b_32_file(blob_path, exclude_tail=32)
        actual = read_exact(blob_path, offset=size - 32, size=32)
        pre_trailer_ok = (actual == expected)

    # Extract current region for reference to a temp dir.
    with tempfile.TemporaryDirectory(prefix="scavenger_") as tmp_dir:
        tmp_dir_path = Path(tmp_dir)
        current_payload_path = tmp_dir_path / "current_payload.bin"
        current_payload_path.write_bytes(original_region)

        splice_result = splice_region_in_place(
            blob_path,
            offset=offset,
            old_size=region_size,
            new_bytes=new_payload,
            pad_byte=0x00,
        )

        do_unkeyed = args.rehash_trailer_blake2b32
        if args.auto_rehash_trailer_blake2b32:
            do_unkeyed = bool(pre_trailer_ok)

        if do_unkeyed or args.rehash_trailer_keyed_blake2b32:
            if size < 32:
                raise RangeError("Blob file too small for 32-byte trailer.")

            key: bytes | None = None
            if args.rehash_trailer_keyed_blake2b32:
                if args.hash_key_hex:
                    key = bytes.fromhex(str(args.hash_key_hex))
                elif args.hash_key:
                    key = str(args.hash_key).encode("utf-8")
                else:
                    raise ValueError("--rehash-trailer-keyed-blake2b32 requires --hash-key or --hash-key-hex.")

            digest = blake2b_32_file(blob_path, key=key, exclude_tail=32)
            _write_tail(blob_path, size=size, tail=digest)

        if args.keep_temp:
            safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in entry.name)
            keep_path = wgs_dir / f"current_payload_c{args.container}_{safe_name}.bin"
            try:
                os.replace(current_payload_path, keep_path)
            except Exception:
                pass

    if original_times is not None:
        try:
            set_file_times(blob_path, original_times)
        except Exception:
            pass

    _p("SUCCESS: blob updated")
    _p(f"  wgs_dir: {wgs_dir}")
    _p(f"  container: {int(args.container)}")
    _p(f"  file_name: {entry.name}")
    _p(f"  blob_file: {blob_path}")
    _p(f"  splice_offset: {offset}")
    _p(f"  reserved_size: {region_size}")
    _p(f"  new_payload_size: {len(new_payload)}")
    _p(f"  padded_bytes: {splice_result.pad_len}")
    if args.backup:
        _p("  backup: enabled")
    if args.auto_rehash_trailer_blake2b32:
        _p(f"  trailer_hash: auto (unkeyed) (pre_valid={bool(pre_trailer_ok)})")
    elif args.rehash_trailer_blake2b32:
        _p("  trailer_hash: blake2b32 (unkeyed)")
    elif args.rehash_trailer_keyed_blake2b32:
        _p("  trailer_hash: blake2b32 (keyed)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xgp-save-scavenger",
        description="Xbox Game Pass (WGS) save blob inspection + in-place splicing tool.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List containers and file entries.")
    _add_common(p_list)
    p_list.set_defaults(func=_cmd_list)

    p_inspect = sub.add_parser("inspect", help="Inspect a resolved GUID blob file.")
    _add_common(p_inspect)
    p_inspect.add_argument("--container", type=int, required=True, help="Container number (container.<n>).")
    p_inspect.add_argument("--file-name", required=True, help="File entry name inside container.<n>.")
    p_inspect.add_argument(
        "--verify-trailer-blake2b32",
        action="store_true",
        help="Check whether last 32 bytes match Blake2b-32 over file[0:-32].",
    )
    p_inspect.add_argument(
        "--verify-trailer-keyed-blake2b32",
        action="store_true",
        help="Same as --verify-trailer-blake2b32, but uses a user-supplied key.",
    )
    p_inspect.add_argument("--hash-key", help="Key material (UTF-8) for keyed Blake2b.")
    p_inspect.add_argument("--hash-key-hex", help="Key material (hex) for keyed Blake2b.")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_splice = sub.add_parser("splice", help="Splice a payload region into a blob file.")
    _add_common(p_splice)
    p_splice.add_argument("--container", type=int, required=True, help="Container number (container.<n>).")
    p_splice.add_argument("--file-name", required=True, help="File entry name inside container.<n>.")
    p_splice.add_argument("--payload", required=True, help="Path to new payload bytes.")
    p_splice.add_argument("--payload-offset", type=int, required=True, help="Offset into the blob file.")
    p_splice.add_argument("--payload-size", type=int, required=True, help="Reserved region size to overwrite.")
    p_splice.add_argument("--keep-temp", action="store_true", help="Keep extracted original region in the WGS folder.")
    p_splice.add_argument("--dry-run", action="store_true", help="Validate and report, but do not write.")
    p_splice.add_argument("--backup", action="store_true", help="Create a .bak copy of the target blob before editing.")
    p_splice.add_argument("--backup-dir", help="Directory for backups (default: WGS folder).")
    p_splice.add_argument(
        "--preserve-times",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Preserve blob atime/mtime via os.utime (default: enabled).",
    )
    p_splice.add_argument(
        "--rehash-trailer-blake2b32",
        action="store_true",
        help="Write Blake2b-32(file[0:-32]) into the last 32 bytes after splice.",
    )
    p_splice.add_argument(
        "--rehash-trailer-keyed-blake2b32",
        action="store_true",
        help="Same as --rehash-trailer-blake2b32, but uses a user-supplied key.",
    )
    p_splice.add_argument(
        "--auto-rehash-trailer-blake2b32",
        action="store_true",
        help="Only rehash trailer if it was already a valid Blake2b-32 trailer before splice.",
    )
    p_splice.add_argument("--hash-key", help="Key material (UTF-8) for keyed Blake2b.")
    p_splice.add_argument("--hash-key-hex", help="Key material (hex) for keyed Blake2b.")
    p_splice.set_defaults(func=_cmd_splice)

    return parser


def main(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return int(args.func(args))
    except (WgsNotFoundError, WgsFormatError, SpliceError) as exc:
        _e(f"ERROR: {exc}")
        return 1
    except HashingUnavailableError as exc:
        _e(f"ERROR: {exc}")
        return 1
    except Exception as exc:
        _e(f"ERROR: unexpected failure: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
