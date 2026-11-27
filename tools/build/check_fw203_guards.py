#!/usr/bin/env python3
"""Offline regression guard for ZV-E10 FW 2.03, macOS Docker, and hardware-verified fixes.

Run after pulling upstream changes (or before committing/building) to ensure
verified hardware fixes, FW 2.03 constants, and bridge-media tests remain intact:

  uv run --with ziglang python tools/build/check_fw203_guards.py
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPFWBOOT_C = ROOT / "src" / "appFwBoot_g4host.c"
BRIDGE_MEDIA_H = ROOT / "src" / "g4host_bridge_media.h"
TEST_BRIDGE_C = ROOT / "src" / "test_bridge_media.c"
LIBOBJ_SHIM_S = ROOT / "src" / "libObjShim.S"
BUILD_PROD_PY = ROOT / "tools" / "build" / "build_prod_image.py"
VERIFY_PROD_PY = ROOT / "tools" / "build" / "verify_prod_image.py"

FW203_LIBOBJ_SHA256 = "cfdc59b94fa56116e9d99154ca03a2c1aaf6039dd272679b78b0b76e21c722ac"
DOCKER_EXT2_IMAGE = "ubuntu:24.04"

_C_TOKEN_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(/\*.*?\*/|//[^\n]*)',
    re.DOTALL,
)


def strip_c_comments(text: str) -> str:
    """Strip C/C++ comments while preserving string/char literals."""
    return _C_TOKEN_RE.sub(lambda m: m.group(1) if m.group(1) is not None else " ", text)


def strip_c_comments_and_strings(text: str) -> str:
    """Strip C/C++ comments and string/char literals."""
    return _C_TOKEN_RE.sub(" ", text)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)
    print(f"[PASS] {msg}")


def check_appfwboot_guards() -> None:
    raw = APPFWBOOT_C.read_text(encoding="utf-8")
    code = strip_c_comments(raw)
    code_nostr = strip_c_comments_and_strings(raw)

    # 1. safe_dladdr recursion guard
    require("safe_dladdr(" in code and "#define dladdr safe_dladdr" in code,
            "appFwBoot_g4host.c preserves safe_dladdr and #define dladdr safe_dladdr")

    # 2. Dynamic GOT lookup for pthread_create (no hardcoded FW dump 0x13d92b0)
    require('find_elf32_got_slot(g4base, "pthread_create")' in code,
            'appFwBoot_g4host.c dynamically resolves libObj GOT pthread_create slot')
    require("0x13d92b0" not in code.lower(),
            "appFwBoot_g4host.c has 0 occurrences of hardcoded 0x13d92b0")

    # 3. 4x libObj *_sus ret0 patches strictly AFTER libObj:infra_tp_sus(0)
    infra_tp_call = 'libObj:infra_tp_sus(0)'
    retire_call = 'g4_retire_duplicate_input_threads(g4base);'
    idx_infra_tp = code.find(infra_tp_call)
    idx_retire = code.find(retire_call, idx_infra_tp if idx_infra_tp >= 0 else 0)
    require(idx_infra_tp >= 0 and idx_retire > idx_infra_tp,
            "g4_handoff_real_device calls libObj:infra_tp_sus(0) before g4_retire_duplicate_input_threads")

    sus_calls = [
        ("uxengine_sus", "patch_thumb_ret0_sig8(g4base + 0x006272b2u"),
        ("grm_sus", "patch_thumb_ret0_sig8(g4base + 0x00686068u"),
        ("infra_tp_sus", "patch_thumb_ret0_sig8(g4base + 0x008b9e54u"),
        ("infra_input_sus", "patch_thumb_ret0_sig8(g4base + 0x008c2394u"),
    ]
    for label, pattern in sus_calls:
        pos = code.find(pattern)
        require(pos > idx_retire,
                f"libObj:{label} patch_thumb_ret0_sig8 placed after infra_tp_sus(0) & thread retirement")

    # 4. Clean UPM poweroff, zero SYS_reboot / reboot() calls
    require("g4_trigger_clean_poweroff(" in code,
            "appFwBoot_g4host.c implements g4_trigger_clean_poweroff")
    require("SYS_reboot" not in code_nostr and re.search(r"\breboot\s*\(", code_nostr) is None,
            "appFwBoot_g4host.c contains zero SYS_reboot or reboot() calls")

    # 5. All 3 language unlock hooks
    for macro in ("ASTRA_OFF_LANG_GET_DST", "ASTRA_OFF_LANG_GET", "ASTRA_OFF_LANG_SET"):
        require(macro in code, f"appFwBoot_g4host.c preserves {macro}")

    # 6. All 4 TP setting hooks
    for macro in (
        "ASTRA_OFF_TP_IS_ON_SETTING",
        "ASTRA_OFF_TP_IS_EN_PANEL_OP",
        "ASTRA_OFF_TP_UIPC_EVENTSW",
        "ASTRA_OFF_TP_IPC_0059000E",
    ):
        require(macro in code, f"appFwBoot_g4host.c preserves {macro}")

    # 7. valloc_msg_wait hook & [INFRA_WRAPPER] allowlist
    require("g5_hook_valloc_msg_wait" in code,
            "appFwBoot_g4host.c preserves g5_hook_valloc_msg_wait")
    require('"[INFRA_WRAPPER]"' in code,
            "appFwBoot_g4host.c preserves [INFRA_WRAPPER] seqlog allowlist")

    # 8. rmdir before symlink on /mnt/sdcard and /media/sdcard (no mkdir on them)
    require('rmdir("/mnt/sdcard")' in code and 'rmdir("/media/sdcard")' in code,
            'appFwBoot_g4host.c runs rmdir("/mnt/sdcard") and rmdir("/media/sdcard") before symlink')
    require(
        re.search(r'\bmkdir\s*\(\s*"/(?:mnt|media)/sdcard"', code) is None,
        "appFwBoot_g4host.c does not call mkdir on /mnt/sdcard or /media/sdcard",
    )


def check_bridge_media_header() -> None:
    raw = BRIDGE_MEDIA_H.read_text(encoding="utf-8")
    code = strip_c_comments(raw)
    code_nostr = strip_c_comments_and_strings(raw)
    require("G4MEDIA_CMD_GET_STATUS_G5" in code,
            "g4host_bridge_media.h preserves G4MEDIA_CMD_GET_STATUS_G5")
    require(
        re.search(r"#define\s+G4MEDIA_CMD_GET_STATUS_G4\s+0x00011002u\b", code) is not None,
        "g4host_bridge_media.h defines G4MEDIA_CMD_GET_STATUS_G4 as 0x00011002u",
    )
    require(
        re.search(r"g4media_patch_u32\s*\([^;]*(?:GET_STATUS|0x0?2b737e8)", code_nostr) is None,
        "g4host_bridge_media.h does not call g4media_patch_u32 on GetStatus literal",
    )
    require(
        "0x11003" not in code_nostr.lower() and "0x00011003" not in code_nostr.lower(),
        "g4host_bridge_media.h contains no 0x11003/0x00011003 code literal",
    )


def check_libobj_shim() -> None:
    text = LIBOBJ_SHIM_S.read_text(encoding="utf-8")
    expected = (
        "Fsys_FormatV2",
        "Fsys_Lock",
        "Fsys_Combine",
        "Fsys_PGEnter",
        "Fsys_PGExit",
        "Fsys_PGStartWriteThru",
        "Fsys_PGStopWriteThru",
    )
    for sym in expected:
        require(re.search(rf"^\s*\.globl\s+{re.escape(sym)}\b", text, re.MULTILINE) is not None,
                f"libObjShim.S exports {sym}")


def check_prod_build_and_verify_scripts() -> None:
    for path in (BUILD_PROD_PY, VERIFY_PROD_PY):
        text = path.read_text(encoding="utf-8")
        require(FW203_LIBOBJ_SHA256 in text,
                f"{path.name} knows FW 2.03 libObj.so SHA-256")
        require("37204" in text,
                f"{path.name} supports FW 2.03 libIMDB.so size 37204")
        require("DOCKER_EXT2_IMAGE" in text,
                f"{path.name} retains DOCKER_EXT2_IMAGE for macOS Docker e2fsprogs")


def run_bridge_media_unit_tests() -> None:
    has_zig = subprocess.run(
        [sys.executable, "-m", "ziglang", "version"],
        capture_output=True,
    ).returncode == 0
    is_linux = platform.system() == "Linux"

    with tempfile.TemporaryDirectory(prefix="astra_guard_") as tmpdir:
        out_bin = Path(tmpdir) / "test_bridge_media"
        if has_zig:
            arch = platform.machine().lower()
            zig_target = (
                "x86_64-linux-gnu" if (is_linux and arch in ("x86_64", "amd64")) else "aarch64-linux-gnu"
            )
            cc_cmd = [sys.executable, "-m", "ziglang", "cc", "-target", zig_target]
        elif is_linux and shutil.which("cc"):
            cc_cmd = ["cc"]
        else:
            raise RuntimeError("No ziglang (run via uv run --with ziglang) or native Linux cc found")

        compile_cmd = [
            *cc_cmd,
            "-O2",
            "-Wall",
            "-Wextra",
            "-I",
            str(ROOT / "src"),
            str(TEST_BRIDGE_C),
            "-o",
            str(out_bin),
        ]
        res_cc = subprocess.run(compile_cmd, capture_output=True, text=True)
        require(
            res_cc.returncode == 0,
            f"test_bridge_media.c compiled cleanly ({' '.join(cc_cmd)}): {res_cc.stderr.strip()}",
        )

        if is_linux:
            res_run = subprocess.run([str(out_bin)], capture_output=True, text=True)
        else:
            if not shutil.which("docker"):
                raise RuntimeError("Docker is required on non-Linux hosts to execute test_bridge_media")
            res_run = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{out_bin}:/t:ro",
                    DOCKER_EXT2_IMAGE,
                    "/t",
                ],
                capture_output=True,
                text=True,
            )
        output = (res_run.stdout or "") + (res_run.stderr or "")
        require(
            res_run.returncode == 0 and "[PASS 18]" in output,
            f"test_bridge_media passed all 18 unit tests (rc={res_run.returncode})",
        )


def main() -> int:
    check_appfwboot_guards()
    check_bridge_media_header()
    check_libobj_shim()
    check_prod_build_and_verify_scripts()
    run_bridge_media_unit_tests()
    print("[SUCCESS] All ZV-E10 FW 2.03 regression guards passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
