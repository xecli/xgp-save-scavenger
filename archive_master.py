"""
archive_master.py

WGS/XGP-focused entrypoint.

This tool targets Microsoft WGS save folders (used by Xbox / Xbox Game Pass titles on PC):
- `containers.index` (in the user WGS directory) enumerates container slots.
- Each slot points to a GUID-named folder that contains:
  - `container.<n>`: a small index listing the "file entries" (names + GUID references)
  - GUID-named blob files: the actual save data blobs referenced by `container.<n>`

Workflow implemented:
1) Parse `containers.index` and the target `container.<n>` to resolve a blob file by name
2) Extract the current payload region (offset+size) to `current_payload.bin` (optional keep)
3) Splice in the new payload bytes at the given offset/size (pad with NULs; abort if larger)
4) Optional: recompute a trailing Blake2b-32 digest (common pattern) and patch it back
5) Print success
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import shutil
from pathlib import Path

from file_splice import (
    NotFoundError,
    PayloadSizeError,
    RangeError,
    read_exact,
    splice_region_in_place,
    get_file_times,
    set_file_times,
    write_exact_at,
)
from hash_utils import HashingUnavailableError, blake2b_32_file
from wgs_parser import ContainersIndex, WgsFormatError, WgsNotFoundError, parse_container_blob_index, resolve_blob_path


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="archive_master.py",
        description="Update a WGS/XGP blob file by splicing a payload region and optionally rehashing a trailer.",
    )
    parser.add_argument(
        "--archive",
        required=True,
        help='Path to a WGS user folder containing "containers.index" (e.g., ...\\SystemAppData\\wgs\\00090000..._...).',
    )

    parser.add_argument("--list", action="store_true", help="List containers and files, then exit.")

    parser.add_argument("--container", type=int, help="Container number (matches container.<n>). Required for splice.")
    parser.add_argument("--file-name", help="Target file entry name inside container.<n>. Required for splice.")
    parser.add_argument("--payload", help="Path to the new payload file (binary). Required for splice.")
    parser.add_argument(
        "--payload-offset",
        type=int,
        help="Byte offset (inside the GUID blob file) where the payload region begins.",
    )
    parser.add_argument(
        "--payload-size",
        type=int,
        help="Size in bytes of the reserved payload region to overwrite (new payload must be <= this).",
    )

    # Optional safety/debug knobs. The core deliverables do not depend on these.
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Keep the extracted current payload region in the WGS folder for inspection.",
    )

    parser.add_argument(
        "--backup",
        action="store_true",
        help="Create a .bak copy of the target GUID blob file before modifying it.",
    )
    parser.add_argument(
        "--backup-dir",
        help="Optional directory for backups (defaults to the WGS user folder).",
    )
    parser.add_argument(
        "--preserve-times",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Preserve the blob file's atime/mtime via os.utime after edits (default: enabled).",
    )

    parser.add_argument(
        "--rehash-trailer-blake2b32",
        action="store_true",
        help="Patch the last 32 bytes of the blob file with Blake2b-32 over (file[0:-32]) after splicing.",
    )
    parser.add_argument(
        "--rehash-trailer-keyed-blake2b32",
        action="store_true",
        help="Same as --rehash-trailer-blake2b32, but keyed (default key is 'archive_integrity_salt').",
    )
    parser.add_argument(
        "--verify-trailer-blake2b32",
        action="store_true",
        help="Verify whether the current file's last 32 bytes match Blake2b-32 over file[0:-32], then exit.",
    )
    parser.add_argument(
        "--auto-rehash-trailer-blake2b32",
        action="store_true",
        help="Only rehash trailer Blake2b-32 if it was already valid before the splice (unkeyed only).",
    )
    parser.add_argument(
        "--hash-key",
        help="Key for keyed Blake2b (UTF-8). Defaults to 'archive_integrity_salt' if not provided.",
    )
    parser.add_argument(
        "--hash-key-hex",
        help="Key for keyed Blake2b in hex (e.g., deadbeef...). Overrides --hash-key.",
    )
    return parser.parse_args(argv)


def _print_list(wgs_user_dir: Path) -> int:
    idx = ContainersIndex.parse(wgs_user_dir)
    print(f"WGS user dir: {wgs_user_dir}")
    print(f"Store package: {idx.store_package}")
    print("")
    for slot in idx.slots:
        container_folder = wgs_user_dir / slot.folder_name
        print(f"Container {slot.container_num}: {slot.name}")
        print(f"  Folder: {container_folder.name}")
        try:
            entries = parse_container_blob_index(container_folder, container_num=slot.container_num)
        except Exception as exc:
            print(f"  ERROR reading container.{slot.container_num}: {exc}")
            continue
        for e in entries:
            print(f"  - {e.name} -> {e.chosen_path.name} ({e.chosen_path.stat().st_size} bytes)")
        print("")
    return 0


def main(argv: list[str]) -> int:
    args = _parse_args(argv)

    wgs_user_dir = Path(args.archive).expanduser().resolve()

    if not wgs_user_dir.exists() or not wgs_user_dir.is_dir():
        print(f"ERROR: --archive must be an existing directory: {wgs_user_dir}", file=sys.stderr)
        return 2
    if args.list:
        try:
            return _print_list(wgs_user_dir)
        except (WgsNotFoundError, WgsFormatError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    if args.verify_trailer_blake2b32:
        # Verification mode: resolve the blob path but do not modify it.
        if args.container is None or not args.file_name:
            print("ERROR: --verify-trailer-blake2b32 requires --container and --file-name", file=sys.stderr)
            return 2
        try:
            entry = resolve_blob_path(wgs_user_dir, container_num=int(args.container), file_name=str(args.file_name))
            blob_path = entry.chosen_path
            if blob_path.stat().st_size < 32:
                print(f"ERROR: blob file too small for a 32-byte trailer: {blob_path}", file=sys.stderr)
                return 1

            expected = blake2b_32_file(blob_path, exclude_tail=32)
            actual = read_exact(blob_path, offset=blob_path.stat().st_size - 32, size=32)
            ok = actual == expected
            print(f"blob_file: {blob_path}")
            print(f"trailer_blake2b32_valid: {ok}")
            return 0 if ok else 1
        except (WgsNotFoundError, WgsFormatError, HashingUnavailableError, NotFoundError, RangeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    # Splice mode (default when not listing).
    missing = []
    if args.container is None:
        missing.append("--container")
    if not args.file_name:
        missing.append("--file-name")
    if not args.payload:
        missing.append("--payload")
    if args.payload_offset is None:
        missing.append("--payload-offset")
    if args.payload_size is None:
        missing.append("--payload-size")
    if missing:
        print(f"ERROR: missing required arguments for splice: {', '.join(missing)}", file=sys.stderr)
        print("Hint: use --list to discover containers and file names.", file=sys.stderr)
        return 2

    payload_path = Path(args.payload).expanduser().resolve()
    if not payload_path.exists() or not payload_path.is_file():
        print(f"ERROR: --payload must be an existing file: {payload_path}", file=sys.stderr)
        return 2

    # Resolve target blob path via containers.index + container.<n>.
    try:
        entry = resolve_blob_path(wgs_user_dir, container_num=int(args.container), file_name=str(args.file_name))
        blob_path = entry.chosen_path

        original_times = get_file_times(blob_path) if args.preserve_times else None

        if args.backup:
            backup_dir = Path(args.backup_dir).expanduser().resolve() if args.backup_dir else wgs_user_dir
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_path = backup_dir / (blob_path.name + ".bak")
            shutil.copy2(blob_path, backup_path)

        new_payload = payload_path.read_bytes()

        # Extract current region for reference.
        offset = int(args.payload_offset)
        region_size = int(args.payload_size)
        with tempfile.TemporaryDirectory(prefix="scavenger_") as tmp_dir:
            tmp_dir_path = Path(tmp_dir)
            current_payload_path = tmp_dir_path / "current_payload.bin"
            current_payload_path.write_bytes(read_exact(blob_path, offset=offset, size=region_size))

            # Optional: determine whether an unkeyed Blake2b-32 trailer is already valid.
            pre_trailer_ok = None
            if args.auto_rehash_trailer_blake2b32:
                if blob_path.stat().st_size < 32:
                    raise RangeError(f"Blob file too small to contain a 32-byte trailer hash: {blob_path}")
                expected = blake2b_32_file(blob_path, exclude_tail=32)
                actual = read_exact(blob_path, offset=blob_path.stat().st_size - 32, size=32)
                pre_trailer_ok = (actual == expected)

            # Perform splice.
            splice_result = splice_region_in_place(
                blob_path,
                offset=offset,
                old_size=region_size,
                new_bytes=new_payload,
                pad_byte=0x00,
            )

            # Optional: patch a trailing Blake2b-32 checksum.
            do_unkeyed = args.rehash_trailer_blake2b32
            do_keyed = args.rehash_trailer_keyed_blake2b32
            if args.auto_rehash_trailer_blake2b32:
                # Only applies to unkeyed mode.
                do_unkeyed = bool(pre_trailer_ok)

            if do_unkeyed or do_keyed:
                if blob_path.stat().st_size < 32:
                    raise RangeError(f"Blob file too small to contain a 32-byte trailer hash: {blob_path}")

                if do_keyed:
                    if args.hash_key_hex:
                        key = bytes.fromhex(str(args.hash_key_hex))
                    elif args.hash_key:
                        key = str(args.hash_key).encode("utf-8")
                    else:
                        key = b"archive_integrity_salt"
                else:
                    key = None

                digest = blake2b_32_file(blob_path, key=key, exclude_tail=32)
                size = blob_path.stat().st_size
                write_exact_at(blob_path, offset=size - 32, data=digest)

            if args.keep_temp:
                safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in entry.name)
                keep_path = wgs_user_dir / f"current_payload_c{args.container}_{safe_name}.bin"
                try:
                    os.replace(current_payload_path, keep_path)
                except Exception:
                    pass

        if original_times is not None:
            try:
                set_file_times(blob_path, original_times)
            except Exception:
                # Best-effort only.
                pass

        print("SUCCESS: WGS blob updated")
        print(f"  wgs_dir: {wgs_user_dir}")
        print(f"  container: {int(args.container)}")
        print(f"  file_name: {entry.name}")
        print(f"  blob_file: {blob_path}")
        print(f"  splice_offset: {offset}")
        print(f"  reserved_size: {region_size}")
        print(f"  new_payload_size: {len(new_payload)}")
        print(f"  padded_bytes: {splice_result.pad_len}")
        if args.rehash_trailer_blake2b32:
            print("  trailer_hash: blake2b32 (unkeyed)")
        if args.rehash_trailer_keyed_blake2b32:
            print("  trailer_hash: blake2b32 (keyed)")
        if args.auto_rehash_trailer_blake2b32:
            print("  trailer_hash: auto (unkeyed)")
        if args.backup:
            print("  backup: enabled")

        return 0

    except (WgsNotFoundError, WgsFormatError, NotFoundError, PayloadSizeError, RangeError, HashingUnavailableError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: unexpected failure: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
