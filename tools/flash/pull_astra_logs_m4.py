#!/usr/bin/env python3
"""Fast read-only ASTRA log puller over M4 stage2-flash (`fetch:` protocol).

Reads FAT12/FAT16/FAT32 directly from `nflasha11` (/log) and `nflasha2` (/setting)
at ~8 MiB/s without dumping the full 500 MiB partition. Strictly read-only.
"""
from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M4_HOST = ROOT.parent / "zve10-backup-repo" / "fastboot-m4-test" / "host"
sys.path.insert(0, str(M4_HOST))

import bootstrap as bs  # noqa: E402


def fetch_range(dev: bs.Device, part: str, offset: int, size: int) -> bytes:
    if offset % 512 != 0:
        raise ValueError(f"offset must be 512-byte aligned: {offset}")
    aligned = ((size + 511) // 512) * 512
    dev.write(f"fetch:{part}:{offset:#010x}:{aligned:#010x}".encode("ascii"))
    tag, body, _ = dev.read_reply()
    if tag != b"DATA":
        raise RuntimeError(f"fetch {part}@{offset:#x}+{aligned:#x}: {tag!r} {body!r}")
    announced = int(body, 16)
    buf = bytearray()
    while len(buf) < announced:
        chunk = bytes(dev.ep_in.read(min(0x8000, announced - len(buf)), timeout=15000))
        if not chunk:
            raise RuntimeError(f"short DATA on {part}: {len(buf)}/{announced}")
        buf.extend(chunk)
    tag, body, _ = dev.read_reply()
    if tag != b"OKAY":
        raise RuntimeError(f"fetch {part} tail: {tag!r} {body!r}")
    return bytes(buf[:size])


class M4FatVolume:
    def __init__(self, dev: bs.Device, part: str):
        self.dev = dev
        self.part = part
        boot = fetch_range(dev, part, 0, 512)
        if boot[510:512] != b"\x55\xaa":
            raise RuntimeError(f"{part}: missing FAT boot signature ({boot[510:512].hex()})")

        self.bps = struct.unpack_from("<H", boot, 11)[0]
        self.spc = boot[13]
        self.res_sec = struct.unpack_from("<H", boot, 14)[0]
        self.fats = boot[16]
        self.roots = struct.unpack_from("<H", boot, 17)[0]
        tot16 = struct.unpack_from("<H", boot, 19)[0]
        spf16 = struct.unpack_from("<H", boot, 22)[0]
        tot32 = struct.unpack_from("<I", boot, 32)[0]
        spf32 = struct.unpack_from("<I", boot, 36)[0]
        self.root_cluster = struct.unpack_from("<I", boot, 44)[0] if spf16 == 0 else 0

        self.total_sectors = tot32 if tot16 == 0 else tot16
        self.spf = spf32 if spf16 == 0 else spf16
        self.root_dir_sectors = (self.roots * 32 + self.bps - 1) // self.bps if self.roots else 0
        self.fat_start_sec = self.res_sec
        self.root_dir_sec = self.fat_start_sec + self.fats * self.spf
        self.data_start_sec = self.root_dir_sec + self.root_dir_sectors

        data_sectors = self.total_sectors - self.data_start_sec
        self.clusters = data_sectors // self.spc if self.spc else 0
        if self.clusters < 4085:
            self.fat_type = "FAT12"
        elif self.clusters < 65525:
            self.fat_type = "FAT16"
        else:
            self.fat_type = "FAT32"

        fat_len = self.spf * self.bps
        self.fat = fetch_range(dev, part, self.fat_start_sec * self.bps, fat_len)

    def read_sectors(self, sec: int, count: int) -> bytes:
        return fetch_range(self.dev, self.part, sec * self.bps, count * self.bps)

    def next_cluster(self, cl: int) -> int:
        if self.fat_type == "FAT12":
            off = cl + (cl // 2)
            if off + 1 >= len(self.fat):
                return 0xFFF
            if cl % 2 == 0:
                return (self.fat[off] | (self.fat[off + 1] << 8)) & 0xFFF
            return (self.fat[off] >> 4) | (self.fat[off + 1] << 4)
        if self.fat_type == "FAT16":
            off = cl * 2
            if off + 1 >= len(self.fat):
                return 0xFFFF
            return struct.unpack_from("<H", self.fat, off)[0]
        off = cl * 4
        if off + 3 >= len(self.fat):
            return 0x0FFFFFFF
        return struct.unpack_from("<I", self.fat, off)[0] & 0x0FFFFFFF

    def is_eof(self, cl: int) -> bool:
        if self.fat_type == "FAT12":
            return cl >= 0xFF8
        if self.fat_type == "FAT16":
            return cl >= 0xFFF8
        return cl >= 0x0FFFFFF8

    def cluster_sec(self, cl: int) -> int:
        return self.data_start_sec + (cl - 2) * self.spc

    def _parse_dir_bytes(self, raw: bytes) -> list[dict]:
        entries: list[dict] = []
        lfn_parts: list[tuple[int, str]] = []
        for i in range(0, len(raw), 32):
            ent = raw[i : i + 32]
            if len(ent) < 32 or ent[0] == 0x00:
                break
            if ent[0] == 0xE5:
                lfn_parts.clear()
                continue
            attr = ent[11]
            if attr == 0x0F:
                seq = ent[0] & 0x1F
                chars = ent[1:11] + ent[14:26] + ent[28:32]
                part = chars.decode("utf-16le", errors="ignore").split("\x00", 1)[0]
                lfn_parts.append((seq, part))
                continue
            if attr & 0x08:  # volume label
                lfn_parts.clear()
                continue
            short_base = ent[:8].decode("latin1", "replace").rstrip(" ")
            short_ext = ent[8:11].decode("latin1", "replace").rstrip(" ")
            short_name = f"{short_base}.{short_ext}" if short_ext else short_base
            if lfn_parts:
                lfn_parts.sort(key=lambda x: x[0])
                long_name = "".join(p for _, p in lfn_parts).strip()
                lfn_parts.clear()
            else:
                long_name = short_name
            cl_hi = struct.unpack_from("<H", ent, 20)[0] if self.fat_type == "FAT32" else 0
            cl_lo = struct.unpack_from("<H", ent, 26)[0]
            cl = (cl_hi << 16) | cl_lo
            size = struct.unpack_from("<I", ent, 28)[0]
            entries.append({
                "name": long_name,
                "short": short_name,
                "cluster": cl,
                "size": size,
                "is_dir": bool(attr & 0x10),
            })
        return entries

    def list_root(self) -> list[dict]:
        if self.fat_type == "FAT32":
            return self.list_dir_cluster(self.root_cluster)
        raw = self.read_sectors(self.root_dir_sec, self.root_dir_sectors)
        return self._parse_dir_bytes(raw)

    def list_dir_cluster(self, start_cl: int) -> list[dict]:
        if start_cl < 2:
            return []
        raw = bytearray()
        cl = start_cl
        seen = set()
        while cl >= 2 and not self.is_eof(cl) and cl not in seen:
            seen.add(cl)
            raw.extend(self.read_sectors(self.cluster_sec(cl), self.spc))
            cl = self.next_cluster(cl)
        return self._parse_dir_bytes(bytes(raw))

    def read_file(self, start_cl: int, size: int, max_bytes: int = 8 * 1024 * 1024) -> bytes:
        if start_cl < 2 or size == 0:
            return b""
        want = min(size, max_bytes)
        # Coalesce contiguous clusters for fast multi-sector fetch
        runs: list[tuple[int, int]] = []
        cl = start_cl
        seen = set()
        cl_bytes = self.spc * self.bps
        total = 0
        while total < want and cl >= 2 and not self.is_eof(cl) and cl not in seen:
            seen.add(cl)
            sec = self.cluster_sec(cl)
            if runs and runs[-1][0] + runs[-1][1] == sec and runs[-1][1] < 2048:
                runs[-1] = (runs[-1][0], runs[-1][1] + self.spc)
            else:
                runs.append((sec, self.spc))
            total += cl_bytes
            cl = self.next_cluster(cl)
        out = bytearray()
        for sec, cnt in runs:
            out.extend(self.read_sectors(sec, cnt))
        return bytes(out[:want])


def dump_partition(dev: bs.Device, part: str, out_dir: Path) -> None:
    print(f"\n=== Partition {part} ===")
    vol = M4FatVolume(dev, part)
    print(f"FAT={vol.fat_type}, bps={vol.bps}, spc={vol.spc} ({vol.spc * vol.bps // 1024} KiB/cl), total_sec={vol.total_sectors}")
    root_entries = vol.list_root()
    pdir = out_dir / part
    pdir.mkdir(parents=True, exist_ok=True)
    for e in root_entries:
        tag = "DIR " if e["is_dir"] else "FILE"
        print(f"  [{tag}] {e['name']} (short={e['short']}, cl={e['cluster']}, size={e['size']:,} B)")
        lname = e["name"].lower()
        if e["is_dir"] and lname in {"astra", "mode"}:
            sub = vol.list_dir_cluster(e["cluster"])
            sdir = pdir / e["name"]
            sdir.mkdir(parents=True, exist_ok=True)
            for s in sub:
                if s["name"] in {".", ".."}:
                    continue
                stag = "DIR " if s["is_dir"] else "FILE"
                print(f"      [{stag}] {s['name']} (short={s['short']}, cl={s['cluster']}, size={s['size']:,} B)")
                if not s["is_dir"]:
                    data = vol.read_file(s["cluster"], s["size"])
                    (sdir / s["name"]).write_bytes(data)
        elif not e["is_dir"] and (
            "canary" in lname or "astra" in lname or lname.endswith(".txt") or lname.endswith(".log")
        ) and e["size"] <= 2 * 1024 * 1024:
            data = vol.read_file(e["cluster"], e["size"])
            (pdir / e["name"]).write_bytes(data)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--reboot", action="store_true")
    args = ap.parse_args()

    out_dir = args.out_dir or (ROOT / "build_out" / "device_logs" / datetime.now().strftime("%Y%m%d-%H%M%S"))
    out_dir.mkdir(parents=True, exist_ok=True)

    dev = bs.Device(bs.wait_for_device(args.timeout))
    try:
        bl, _ = dev.require("getvar:version-bootloader")
        print(f"[+] Connected: {bl.decode()}")
        dump_partition(dev, "nflasha11", out_dir)
        dump_partition(dev, "nflasha2", out_dir)
        if args.reboot:
            body, _ = dev.require("reboot")
            print(f"[+] reboot: OKAY {body!r}")
    finally:
        dev.close()
    print(f"\n[+] Saved logs to: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
