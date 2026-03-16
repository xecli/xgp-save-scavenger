.---------------------------.
|  _                      _ |
| /_`_  _    _  _  _  _  /_/|
|._//_ /_||//_'/ //_//_'/ \ |
|                 _/        |
'---------------------------'

Xbox Game Pass (PC) / Windows Gaming Services (WGS) save blob inspection + in-place splicing toolkit for Windows.

Scavenger is for developers and save tinkerers who need a repeatable, safe way to:
- enumerate WGS containers and entries,
- resolve the underlying GUID blob file,
- splice a fixed payload region while preserving surrounding bytes,
- optionally verify/rehash a simple trailing Blake2b-32 checksum when the format matches.

## What It Is (And Isn’t)

It is:
- A WGS locator: parses `containers.index` + `container.<n>` and maps a friendly file name to the real GUID blob file.
- A safe splicer: overwrites `[payload_offset, payload_offset + payload_size)` and NUL-pads if needed.
- A small integrity helper: verifies/rehashes a trailing Blake2b-32 digest over `file[0:-32]` (unkeyed, or keyed with a user-supplied key).

It is not:
- A universal cloud resign tool. If your title/platform uses ECDSA signatures or a keyed MAC you do not have, modified saves may fail validation.
- A game-specific save editor. You must know the correct payload offset/size for the blob format you are editing.

## Layout

- `scavenger.py`: primary CLI entrypoint (recommended)
- `archive_master.py`: legacy single-command CLI (kept for compatibility)
- `wgs_parser.py`: WGS parsing (`containers.index` + `container.<n>`)
- `file_splice.py`: format-agnostic safe splicing utilities
- `hash_utils.py`: Blake2b helpers (streaming)
- `tests/`: synthetic fixtures + `unittest` coverage

## Requirements

- Windows (WGS)
- Python 3.10+ recommended
- `cryptography` only if you use the optional hash verify/rehash flags

Install:

```powershell
python -m pip install -r .\requirements.txt
```

## Quickstart

All WGS saves live under:

`C:\Users\<YourUsername>\AppData\Local\Packages\<GamePackageName>\SystemAppData\wgs\`

Pick the per-user folder inside (looks like `00090000..._...`) and point `--wgs` at it.

Backup first: copy the entire WGS folder elsewhere before modifying anything.

List containers and entries:

```powershell
python .\scavenger.py list --wgs "C:\path\to\wgs\00090000..._..."
```

Inspect one entry (and optionally verify a Blake2b-32 trailer):

```powershell
python .\scavenger.py inspect --wgs "C:\path\to\wgs\00090000..._..." --container 1 --file-name "save.dat" --verify-trailer-blake2b32
```

Dry-run a splice (validates ranges and payload size, writes nothing):

```powershell
python .\scavenger.py splice --wgs "C:\path\to\wgs\00090000..._..." --container 1 --file-name "save.dat" --payload "C:\path\to\new_payload.bin" --payload-offset 128 --payload-size 65536 --dry-run
```

Splice with backup + preserved timestamps:

```powershell
python .\scavenger.py splice --wgs "C:\path\to\wgs\00090000..._..." --container 1 --file-name "save.dat" --payload "C:\path\to\new_payload.bin" --payload-offset 128 --payload-size 65536 --backup --preserve-times
```

Splice and rehash a trailing Blake2b-32 (only if your blob actually uses this pattern):

```powershell
python .\scavenger.py splice --wgs "C:\path\to\wgs\00090000..._..." --container 1 --file-name "save.dat" --payload "C:\path\to\new_payload.bin" --payload-offset 128 --payload-size 65536 --rehash-trailer-blake2b32
```

Auto rehash (safer): only rehash if the trailer was already valid pre-splice:

```powershell
python .\scavenger.py splice --wgs "C:\path\to\wgs\00090000..._..." --container 1 --file-name "save.dat" --payload "C:\path\to\new_payload.bin" --payload-offset 128 --payload-size 65536 --auto-rehash-trailer-blake2b32
```

Keyed trailer variant (you must supply the key):

```powershell
python .\scavenger.py splice --wgs "C:\path\to\wgs\00090000..._..." --container 1 --file-name "save.dat" --payload "C:\path\to\new_payload.bin" --payload-offset 128 --payload-size 65536 --rehash-trailer-keyed-blake2b32 --hash-key-hex "deadbeef..."
```

## Format Assumptions

WGS-specific (encoded in `wgs_parser.py`):
- `containers.index` provides container slots that point to GUID-named subfolders.
- Each slot subfolder contains `container.<n>` which lists file entries (names) and GUID references.
- The actual save blobs are GUID-named files in the same slot folder. Scavenger resolves which GUID file exists and targets that file.

Game-specific (you must supply):
- Many games wrap the real save payload inside a header/trailer. You must provide `--payload-offset` and `--payload-size` for the region to overwrite.
- If your blob has an authenticated signature (ECDSA/HMAC) covering the edited bytes, you generally cannot “fix” it without the appropriate key; validation may reject the blob.

## Safety Notes

- Refuses to grow the reserved region: if `len(payload) > --payload-size`, it aborts without writing.
- Splicing is in-place. If something fails mid-write, Scavenger attempts a best-effort rollback for that region.
- Use `--backup` to create a `.bak` copy of the target GUID blob file before modifying it.

## Development

Run unit tests:

```powershell
python -m unittest discover -s .\tests
```
