#!/usr/bin/env python3
"""One-shot offline FW 2.03 production build pipeline.

Run via:
  uv run --with ziglang --with pyelftools --with capstone python tools/build/build_all.py [--fast] [--skip-sparse]
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build_out"
PY = sys.executable

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3
RAW_SIZE = 314_572_800


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_stage(label: str, script: Path, extra: list[str] | None = None) -> None:
    cmd = [PY, str(script), *(extra or [])]
    print(f"\n=== [{label}] {' '.join(cmd)} ===", flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def sparse_roundtrip_verify(simg: Path, raw: Path) -> str:
    """Lossless Android sparse decode; return reconstructed SHA-256."""
    data = simg.read_bytes()
    if len(data) < 28:
        raise RuntimeError(f"{simg}: truncated sparse header")
    magic, major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _crc = struct.unpack_from(
        "<IHHHHIIII", data, 0
    )
    if magic != SPARSE_MAGIC:
        raise RuntimeError(f"{simg}: bad magic 0x{magic:08x} (want 0x{SPARSE_MAGIC:08x})")
    if file_hdr_sz != 28 or chunk_hdr_sz != 12:
        raise RuntimeError(f"{simg}: unexpected header sizes file={file_hdr_sz} chunk={chunk_hdr_sz}")

    out = bytearray()
    pos = file_hdr_sz
    for _ in range(total_chunks):
        if pos + chunk_hdr_sz > len(data):
            raise RuntimeError(f"{simg}: truncated chunk header at {pos}")
        chunk_type, _reserved, chunk_sz, total_sz = struct.unpack_from("<HHII", data, pos)
        if total_sz < chunk_hdr_sz:
            raise RuntimeError(f"{simg}: invalid chunk total_sz={total_sz}")
        payload = data[pos + chunk_hdr_sz : pos + total_sz]
        nbytes = chunk_sz * blk_sz
        if chunk_type == CHUNK_RAW:
            if len(payload) != nbytes:
                raise RuntimeError(f"{simg}: RAW chunk payload {len(payload)} != {nbytes}")
            out.extend(payload)
        elif chunk_type == CHUNK_FILL:
            if len(payload) != 4:
                raise RuntimeError(f"{simg}: FILL chunk payload len {len(payload)} != 4")
            fill = payload * (nbytes // 4)
            if nbytes % 4:
                fill += payload[: nbytes % 4]
            out.extend(fill[:nbytes])
        elif chunk_type == CHUNK_DONT_CARE:
            out.extend(b"\x00" * nbytes)
        else:
            raise RuntimeError(f"{simg}: unsupported chunk type 0x{chunk_type:04x}")
        pos += total_sz

    if len(out) != total_blks * blk_sz:
        raise RuntimeError(f"{simg}: reconstructed {len(out)} != header {total_blks * blk_sz}")
    if len(out) != RAW_SIZE:
        raise RuntimeError(f"{simg}: reconstructed size {len(out)} != expected raw {RAW_SIZE}")

    recon_sha = hashlib.sha256(bytes(out)).hexdigest()
    raw_sha = sha256_file(raw)
    if recon_sha != raw_sha:
        raise RuntimeError(
            f"{simg}: sparse round-trip SHA-256 mismatch\n"
            f"  reconstructed={recon_sha}\n"
            f"  raw          ={raw_sha}"
        )
    print(f"[PASS] sparse lossless round-trip SHA-256 matches {raw.name}", flush=True)
    return recon_sha


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fast", action="store_true", help="skip early stages when outputs already exist")
    ap.add_argument("--skip-sparse", action="store_true", help="skip .simg generation and round-trip verify")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    # 1. patch_im_elf.py
    im_out = OUT / "im_patched.elf"
    if not (args.fast and im_out.is_file()):
        run_stage("1/patch_im_elf", ROOT / "tools/build/patch_im_elf.py")
    else:
        print(f"[skip --fast] {im_out} exists", flush=True)

    # 2. patch_mwf_shadow.py
    mwf_out = OUT / "libMWF.so"
    if not (args.fast and mwf_out.is_file()):
        run_stage("2/patch_mwf_shadow", ROOT / "tools/build/patch_mwf_shadow.py")
    else:
        print(f"[skip --fast] {mwf_out} exists", flush=True)

    # 3. generate_hybrid_imdb.py --variant fw
    imdb_out = OUT / "libIMDB_g5_fw.so"
    if not (args.fast and imdb_out.is_file() and imdb_out.stat().st_size == 37204):
        run_stage("3/generate_hybrid_imdb", ROOT / "tools/build/generate_hybrid_imdb.py", ["--variant", "fw"])
    else:
        print(f"[skip --fast] {imdb_out} exists size=37204", flush=True)

    # 4. build_libobjshim.py
    shim_out = OUT / "libObjShim.so"
    if not (args.fast and shim_out.is_file()):
        run_stage("4/build_libobjshim", ROOT / "tools/build/build_libobjshim.py")
    else:
        print(f"[skip --fast] {shim_out} exists", flush=True)

    # 5. batch_rename_g5.py
    rename_outs = [OUT / "libOb5.so", OUT / "libmp5.so", OUT / "appFw.so", OUT / "AdjChkConfig.so"]
    if not (args.fast and all(p.is_file() for p in rename_outs)):
        run_stage("5/batch_rename_g5", ROOT / "tools/build/batch_rename_g5.py")
    else:
        print("[skip --fast] batch_rename_g5 outputs exist", flush=True)

    # 6. build_appfwboot.py --target all (ALWAYS after batch_rename_g5)
    run_stage("6/build_appfwboot", ROOT / "tools/build/build_appfwboot.py", ["--target", "all"])

    # 7. build_prod_image.py
    run_stage("7/build_prod_image", ROOT / "tools/build/build_prod_image.py")

    # 8. verify_prod_image.py
    run_stage("8/verify_prod_image", ROOT / "tools/build/verify_prod_image.py")

    raw_bin = OUT / "nflasha15_astra_prod.bin"
    simg = OUT / "nflasha15_astra_prod.simg"
    stock_simg = OUT / "nflasha15_stock.simg"

    # 9. sparse + lossless round-trip
    if not args.skip_sparse:
        make_sparse = ROOT / "tools/flash/toolkit_fastboot/tools/make_sparse.py"
        run_stage(
            "9/make_sparse",
            make_sparse,
            ["--raw", str(raw_bin), "--output", str(simg)],
        )
        sparse_roundtrip_verify(simg, raw_bin)
    else:
        print("[skip --skip-sparse] sparse generation/verify omitted", flush=True)

    # 10. check_fw203_guards.py
    run_stage("10/check_fw203_guards", ROOT / "tools/build/check_fw203_guards.py")

    print("\n========== BUILD SUMMARY ==========", flush=True)
    for path in (raw_bin, simg if simg.is_file() else None, stock_simg if stock_simg.is_file() else None):
        if path is None:
            continue
        digest = sha256_file(path)
        print(f"  {path.relative_to(ROOT)}  {path.stat().st_size} B  sha256={digest}", flush=True)
    print("========== BUILD COMPLETE ==========", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
