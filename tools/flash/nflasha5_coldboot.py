#!/usr/bin/env python3
"""Sony ZV-E10 (FW 2.03) nflasha5 Sector-0 Cold-Boot Switch & Instant WBI1 Rollback Tool.

Works with the verified M4 Mac `stage2-flash-20261026` fastboot payload
(`zve10-backup-repo/fastboot-m4-test/prebuilt/stage2-flash.bin`).

Safety guarantees:
  - Touches ONLY sector 0 (512 bytes) of `nflasha5` (LBA 0x2C000).
  - Never touches bytes [512 : 62,914,560] (the WBI1 section table and compressed RAM image).
  - Never writes `invl` / `prof` (which would trigger Loader2 bm=12 BIS & reset Backup/Date).
  - Reads back `nflasha5[0:4096]` before and after writing, asserting exact byte equality on
    both [0:512] (target header) and [512:4096] (untouched factory section table).

Usage:
  # 1. Offline: build & verify the 512B cold-boot and factory-WBI1 headers (no camera)
  python3 tools/flash/nflasha5_coldboot.py --prepare-only

  # 2. Read-only live status check (requires stage2-flash running on camera)
  DYLD_LIBRARY_PATH=/opt/homebrew/lib <venv-python> tools/flash/nflasha5_coldboot.py --status

  # 3. Phase 1: switch nflasha5[0:4] WBI1 -> COLD (only 512B written)
  DYLD_LIBRARY_PATH=/opt/homebrew/lib <venv-python> tools/flash/nflasha5_coldboot.py --mode cold --reboot

  # 4. Instant 0.01s rollback: restore factory WBI1 header (only 512B written)
  DYLD_LIBRARY_PATH=/opt/homebrew/lib <venv-python> tools/flash/nflasha5_coldboot.py --mode restore-wbi --reboot
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ASTRA_ROOT = HERE.parents[1]
RESEARCH_ROOT = ASTRA_ROOT.parent
M4_HOST_DIR = RESEARCH_ROOT / "zve10-backup-repo" / "fastboot-m4-test" / "host"

FACTORY_A5 = ASTRA_ROOT / "firmware" / "backup" / "nflasha5.bin"
FACTORY_A15 = ASTRA_ROOT / "firmware" / "backup" / "nflasha15.bin"
PROD_A15_BIN = ASTRA_ROOT / "build_out" / "nflasha15_astra_prod.bin"
PROD_A15_SIMG = ASTRA_ROOT / "build_out" / "nflasha15_astra_prod.simg"

OUT_DIR = ASTRA_ROOT / "build_out"
HDR_WBI1 = OUT_DIR / "nflasha5_hdr_wbi1_factory.bin"
HDR_COLD = OUT_DIR / "nflasha5_hdr_cold.bin"
MANIFEST_PATH = OUT_DIR / "nflasha5_coldboot_manifest.json"

EXPECTED_FACTORY_A5_SIZE = 62_914_560
EXPECTED_FACTORY_A5_SHA256 = "aa584ec93b17f786e6ffbdfe732ce351a17d3219119f0c549741999eea4832e5"
EXPECTED_STAGE2_ID = "stage2-flash-20261026"
FORBIDDEN_MAGICS = {b"invl", b"prof", b"WBI0"}
COLD_MAGIC = b"COLD"
WBI1_MAGIC = b"WBI1"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def prepare_offline() -> dict:
    if not FACTORY_A5.is_file():
        raise FileNotFoundError(f"Factory nflasha5 backup missing: {FACTORY_A5}")
    a5_size = FACTORY_A5.stat().st_size
    if a5_size != EXPECTED_FACTORY_A5_SIZE:
        raise ValueError(f"Factory nflasha5 size mismatch: {a5_size} != {EXPECTED_FACTORY_A5_SIZE}")

    a5_sha = sha256_file(FACTORY_A5)
    if a5_sha != EXPECTED_FACTORY_A5_SHA256:
        raise ValueError(f"Factory nflasha5 SHA-256 mismatch: {a5_sha} != {EXPECTED_FACTORY_A5_SHA256}")

    with FACTORY_A5.open("rb") as f:
        first_4k = f.read(4096)

    fac_hdr = first_4k[:512]
    guard_tail = first_4k[512:4096]

    if fac_hdr[:4] != WBI1_MAGIC:
        raise ValueError(f"Unexpected factory magic: {fac_hdr[:4]!r}")

    cold_hdr = COLD_MAGIC + fac_hdr[4:]
    if len(fac_hdr) != 512 or len(cold_hdr) != 512:
        raise ValueError("Header size must be strictly 512 bytes")
    if cold_hdr[:4] in FORBIDDEN_MAGICS or cold_hdr[:4] == WBI1_MAGIC:
        raise ValueError(f"Refusing unsafe magic: {cold_hdr[:4]!r}")

    diff_positions = [i for i in range(512) if fac_hdr[i] != cold_hdr[i]]
    if diff_positions != [0, 1, 2, 3]:
        raise ValueError(f"Expected diff only at bytes 0..3, got {diff_positions}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    HDR_WBI1.write_bytes(fac_hdr)
    HDR_COLD.write_bytes(cold_hdr)

    # Re-read from disk to verify written artifacts.
    assert HDR_WBI1.read_bytes() == fac_hdr
    assert HDR_COLD.read_bytes() == cold_hdr

    manifest = {
        "factory_nflasha5": {
            "path": str(FACTORY_A5),
            "bytes": a5_size,
            "sha256": a5_sha,
            "nonzero_sector0": sum(1 for b in fac_hdr if b),
        },
        "hdr_wbi1_factory": {
            "path": str(HDR_WBI1),
            "bytes": 512,
            "magic": WBI1_MAGIC.decode("ascii"),
            "sha256": sha256_bytes(fac_hdr),
        },
        "hdr_cold": {
            "path": str(HDR_COLD),
            "bytes": 512,
            "magic": COLD_MAGIC.decode("ascii"),
            "sha256": sha256_bytes(cold_hdr),
            "diff_offsets": diff_positions,
        },
        "section_table_guard_512_4096": {
            "offset": 512,
            "bytes": len(guard_tail),
            "sha256": sha256_bytes(guard_tail),
        },
        "companion_images": {},
    }
    for key, p in (
        ("factory_nflasha15", FACTORY_A15),
        ("prod_nflasha15_bin", PROD_A15_BIN),
        ("prod_nflasha15_simg", PROD_A15_SIMG),
    ):
        if p.is_file():
            manifest["companion_images"][key] = {
                "path": str(p),
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
            }

    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def load_verified_offline() -> tuple[bytes, bytes, bytes, dict]:
    if not (HDR_WBI1.is_file() and HDR_COLD.is_file() and MANIFEST_PATH.is_file()):
        manifest = prepare_offline()
    else:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    wbi1 = HDR_WBI1.read_bytes()
    cold = HDR_COLD.read_bytes()
    assert len(wbi1) == 512 and wbi1[:4] == WBI1_MAGIC
    assert len(cold) == 512 and cold[:4] == COLD_MAGIC
    assert wbi1[4:] == cold[4:]
    assert sha256_bytes(wbi1) == manifest["hdr_wbi1_factory"]["sha256"]
    assert sha256_bytes(cold) == manifest["hdr_cold"]["sha256"]

    with FACTORY_A5.open("rb") as f:
        guard = f.read(4096)[512:4096]
    assert sha256_bytes(guard) == manifest["section_table_guard_512_4096"]["sha256"]
    return wbi1, cold, guard, manifest


def _import_m4_helpers():
    sys.path.insert(0, str(M4_HOST_DIR))
    import bootstrap as bs  # type: ignore
    import restore_rescue as rr  # type: ignore
    return bs, rr


def describe_nflasha15_sb(blk: bytes) -> str:
    magic = struct.unpack_from("<H", blk, 1024 + 56)[0]
    blocks = struct.unpack_from("<I", blk, 1024 + 4)[0]
    inodes = struct.unpack_from("<I", blk, 1024 + 0)[0]
    if magic != 0xEF53:
        return f"NOT_EXT2 (magic=0x{magic:04x})"
    kind = "FACTORY_2.03" if blocks == 243_264 else ("ASTRA_PROD" if blocks == 307_200 else "OTHER")
    return f"ext2 {kind} (blocks={blocks:,}, inodes={inodes:,})"


def run_live(mode: str, timeout_s: int, do_reboot: bool) -> int:
    wbi1, cold, guard, _ = load_verified_offline()
    bs, rr = _import_m4_helpers()

    print(f"[*] Waiting for M4 stage2-flash device ({timeout_s}s)...", flush=True)
    dev = bs.Device(bs.wait_for_device(timeout_s))
    try:
        bs.verify_running_stage2(dev, EXPECTED_STAGE2_ID, allow_writer=True)
        print(f"[+] Verified running bootloader: {EXPECTED_STAGE2_ID} (writable)", flush=True)

        cur_a5 = rr.fetch(dev, "nflasha5", 4096)
        cur_a15 = rr.fetch(dev, "nflasha15", 4096)
        cur_hdr = cur_a5[:512]
        cur_guard = cur_a5[512:4096]

        print(f"[*] Current nflasha5[0:4]    : {cur_hdr[:4]!r} (sha256={sha256_bytes(cur_hdr)[:16]}...)")
        print(f"[*] Current nflasha5[512:4K] : {'FACTORY_INTACT' if cur_guard == guard else 'MISMATCH!'}")
        print(f"[*] Current nflasha15 SB     : {describe_nflasha15_sb(cur_a15)}")

        if mode == "status":
            return 0

        if cur_guard != guard:
            raise RuntimeError("Refusing write: nflasha5[512:4096] does not match factory backup!")

        target = cold if mode == "cold" else wbi1
        label = "COLD (bm=1 cold boot)" if mode == "cold" else "WBI1 (factory warm snapshot)"

        if cur_hdr == target:
            print(f"[+] nflasha5[0:512] is ALREADY {label}; no write needed.")
        else:
            print(f"[*] Writing 512 bytes (sector 0 only) -> {label}...", flush=True)
            bs.download(dev, target)
            dev.require("flash:nflasha5")

            after_a5 = rr.fetch(dev, "nflasha5", 4096)
            if after_a5[:512] != target:
                raise RuntimeError(
                    f"Readback mismatch on nflasha5[0:512]: got {after_a5[:16].hex()}, expected {target[:16].hex()}"
                )
            if after_a5[512:4096] != guard:
                raise RuntimeError("CRITICAL: nflasha5[512:4096] changed unexpectedly!")
            print(f"[PASS] Readback verified 100% byte-identical: magic={after_a5[:4]!r}, [512:4096] untouched!", flush=True)

        if do_reboot:
            print("[*] Sending fastboot reboot...", flush=True)
            dev.require("reboot")
            print("[+] Reboot sent OKAY.", flush=True)
        return 0
    finally:
        dev.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="ZV-E10 nflasha5 sector-0 cold-boot toggle & WBI1 rollback")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--prepare-only", action="store_true", help="Offline: generate & verify 512B headers and manifest")
    g.add_argument("--status", action="store_true", help="Live read-only: inspect nflasha5[0:4096] and nflasha15 SB")
    g.add_argument("--mode", choices=("cold", "restore-wbi"), help="Live: write 512B cold or factory WBI1 header")
    ap.add_argument("--timeout", type=int, default=60, help="USB wait timeout in seconds (default: 60)")
    ap.add_argument("--reboot", action="store_true", help="Send fastboot reboot after verified write")
    args = ap.parse_args()

    if args.prepare_only:
        manifest = prepare_offline()
        print("[PASS] Offline preparation & verification complete:")
        print(f"  Factory nflasha5 : {manifest['factory_nflasha5']['sha256']} ({manifest['factory_nflasha5']['bytes']:,} B)")
        print(f"  WBI1 512B header : {HDR_WBI1} (sha256={manifest['hdr_wbi1_factory']['sha256']})")
        print(f"  COLD 512B header : {HDR_COLD} (sha256={manifest['hdr_cold']['sha256']}, diff={manifest['hdr_cold']['diff_offsets']})")
        print(f"  Guard [512:4096] : sha256={manifest['section_table_guard_512_4096']['sha256']}")
        print(f"  Manifest         : {MANIFEST_PATH}")
        return 0

    return run_live("status" if args.status else args.mode, args.timeout, args.reboot)


if __name__ == "__main__":
    raise SystemExit(main())
