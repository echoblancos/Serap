from __future__ import annotations

import random
import struct
from datetime import datetime, timezone
from pathlib import Path

def _random_timestamp(seed: int) -> int:
    rng = random.Random(seed)
    start = int(datetime(2023, 1, 1, tzinfo=timezone.utc).timestamp())
    end = int(datetime(2024, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())
    return rng.randint(start, end)

def _scrub_dos_stub(buf: bytearray, e_lfanew: int) -> bool:

    stub_end = min(e_lfanew, len(buf))

    if stub_end <= 0x80:
        return False
    for i in range(0x80, stub_end):
        buf[i] = 0x00
    return True

def stomp(exe_path: str, seed: int) -> str:
    p = Path(exe_path)
    data = bytearray(p.read_bytes())
    if len(data) < 0x40 or data[:2] != b"MZ":
        return "skipped (not a PE)"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return "skipped (invalid PE header)"

    ts = _random_timestamp(seed)
    report = []

    struct.pack_into("<I", data, e_lfanew + 8, ts)
    report.append("file_header")

    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32plus = magic == 0x20B
    data_dir_off = opt + (0x70 if pe32plus else 0x60)

    num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    size_opt = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sections_off = e_lfanew + 24 + size_opt

    def rva_to_off(rva: int) -> int | None:
        for i in range(num_sections):
            s = sections_off + 40 * i
            vsize = struct.unpack_from("<I", data, s + 8)[0]
            vaddr = struct.unpack_from("<I", data, s + 12)[0]
            raw_size = struct.unpack_from("<I", data, s + 16)[0]
            raw_off = struct.unpack_from("<I", data, s + 20)[0]
            if vaddr <= rva < vaddr + max(vsize, raw_size):
                return raw_off + (rva - vaddr)
        return None

    def stomp_dir_ts(dir_index: int, ts_off_in_entry: int, label: str):
        rva = struct.unpack_from("<I", data, data_dir_off + dir_index * 8)[0]
        size = struct.unpack_from("<I", data, data_dir_off + dir_index * 8 + 4)[0]
        if rva == 0 or size == 0:
            return
        off = rva_to_off(rva)
        if off is None or off + ts_off_in_entry + 4 > len(data):
            return
        struct.pack_into("<I", data, off + ts_off_in_entry, ts)
        report.append(label)

    stomp_dir_ts(0, 4, "export")

    stomp_dir_ts(2, 4, "resource")

    debug_rva = struct.unpack_from("<I", data, data_dir_off + 6 * 8)[0]
    debug_size = struct.unpack_from("<I", data, data_dir_off + 6 * 8 + 4)[0]
    if debug_rva and debug_size:
        debug_off = rva_to_off(debug_rva)
        if debug_off is not None:
            entry_size = 28
            n = debug_size // entry_size
            for i in range(n):
                struct.pack_into("<I", data, debug_off + i * entry_size + 4, ts)
            if n:
                report.append(f"debug*{n}")

    if _scrub_dos_stub(data, e_lfanew):
        report.append("dos_gap")

    p.write_bytes(bytes(data))
    return f"ts=0x{ts:08x} ({datetime.utcfromtimestamp(ts).date()}), rewrote: {', '.join(report)}"

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("exe")
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=0)
    a = ap.parse_args()
    print(stomp(a.exe, a.seed))
