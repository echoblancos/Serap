import argparse
import json
import struct
import sys
from pathlib import Path

import pefile

PROLOG_MOV_R10_RCX = bytes.fromhex("4c8bd1")
MOV_EAX_IMM32     = 0xB8
SYSCALL_OP        = bytes.fromhex("0f05")

def ror13_hash(name: bytes) -> int:
    h = 0
    for b in name:
        h = ((h >> 13) | (h << (32 - 13))) & 0xFFFFFFFF
        h = (h + b) & 0xFFFFFFFF
    return h

def extract(dll_path: Path) -> dict:
    pe = pefile.PE(str(dll_path), fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
    )

    image_base = pe.OPTIONAL_HEADER.ImageBase
    exports = pe.DIRECTORY_ENTRY_EXPORT.symbols

    results = {}
    hooked = []
    for sym in exports:
        if sym.name is None:
            continue
        name = sym.name.decode("latin1", "ignore")
        if not (name.startswith("Nt") or name.startswith("Zw")):
            continue

        rva = sym.address
        try:
            stub = pe.get_data(rva, 16)
        except pefile.PEFormatError:
            continue

        if not stub.startswith(PROLOG_MOV_R10_RCX):
            hooked.append(name)
            continue
        if stub[3] != MOV_EAX_IMM32:
            hooked.append(name)
            continue

        ssn = struct.unpack("<I", stub[4:8])[0]

        if ssn & 0xFFFF0000:
            hooked.append(name)
            continue

        results[name] = {
            "ssn": ssn,
            "rva": rva,
            "hash": f"0x{ror13_hash(name.encode()):08X}",
        }

    return {
        "image_base": f"0x{image_base:X}",
        "machine": "x64",
        "export_count": len(exports),
        "resolved": results,
        "hooked_or_unknown": hooked,
    }

def emit_nim_const(table: dict, out: Path) -> None:
    lines = [
        "import std/tables",
        "",
        "const SyscallBaseline* = {",
    ]
    for name in sorted(table["resolved"].keys()):
        rec = table["resolved"][name]
        lines.append(f'  "{name}": {rec["ssn"]}\'u32,')
    lines.append("}.toTable")
    lines.append("")
    out.write_text("\n".join(lines))

def main() -> int:
    ap = argparse.ArgumentParser(description="ntdll SSN extractor")
    ap.add_argument("dll", help="Path to a captured ntdll.dll")
    ap.add_argument(
        "-o",
        "--out",
        default="./ssn_table.json",
        help="JSON output path",
    )
    ap.add_argument(
        "--nim",
        default=None,
        help="If given, also emit a Nim const module at this path",
    )
    args = ap.parse_args()

    dll = Path(args.dll).resolve()
    if not dll.is_file():
        print(f"[!] not a file: {dll}", file=sys.stderr)
        return 2

    table = extract(dll)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(table, indent=2))
    print(
        f"[+] {len(table['resolved'])} syscalls resolved, "
        f"{len(table['hooked_or_unknown'])} hooked/unknown -> {out}"
    )

    if args.nim:
        emit_nim_const(table, Path(args.nim))
        print(f"[+] Nim baseline written -> {args.nim}")

    return 0

if __name__ == "__main__":
    sys.exit(main())
