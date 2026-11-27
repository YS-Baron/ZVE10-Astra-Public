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
BRIDGE_OPTICS_H = ROOT / "src" / "g4host_bridge_optics.h"
TEST_BRIDGE_C = ROOT / "src" / "test_bridge_media.c"
LIBOBJ_SHIM_S = ROOT / "src" / "libObjShim.S"
BUILD_PROD_PY = ROOT / "tools" / "build" / "build_prod_image.py"
VERIFY_PROD_PY = ROOT / "tools" / "build" / "verify_prod_image.py"
OUT = ROOT / "build_out"
FW_LIBOBJ = ROOT / "firmware" / "gen4" / "lib" / "libObj.so"
FW_BACKUP_IMG = ROOT / "firmware" / "backup" / "nflasha15.bin"

FW203_LIBOBJ_SHA256 = "cfdc59b94fa56116e9d99154ca03a2c1aaf6039dd272679b78b0b76e21c722ac"
DOCKER_EXT2_IMAGE = "ubuntu:24.04"

# FW 2.03 libObj.so prologue bytes (verified against firmware/gen4/lib/libObj.so)
LIBOBJ_PROLOGUES = {
    0x008B9E54: bytes.fromhex("b0b584b004af0546"),  # infra_tp_sus
    0x008C2394: bytes.fromhex("b0b584b004af0546"),  # infra_input_sus
    0x007755B0: bytes.fromhex("f0b583b000af124d"),  # rm_wait_sig
    0x00774110: bytes.fromhex("80b500af01f0e4fb"),  # rm_exit
    0x006F923C: bytes.fromhex("80b5062100af0220"),  # grm_term
    0x00775120: bytes.fromhex("f0b583b0441e00af"),  # rm_wait
    0x008C0DB8: bytes.fromhex("2de9f0478ab004af"),  # osal_send
    0x006272B2: bytes.fromhex("80b500afe3f602e0"),  # uxengine_sus
    0x00686068: bytes.fromhex("b0b54ff480401c4c"),  # grm_sus
}

APPFW_GOT_EXPECTED = {
    0x0377B408: "__assert_fail",
    0x0377B5E4: "osal_valloc_msg_wait",
    0x0377AE50: "_ZNSt18condition_variable4waitERSt11unique_lockISt5mutexE",
    0x0377AD5C: "osal_snd_sync_direct",
    0x0377B270: "GRM_fbrmCheckUpdateFinished",
    0x0377AFE0: "_ZN2ux6gfxeng14GraphicsEngine15drawFramebufferEv",
    0x0377B664: "_ZN2ux6wgtsys12WidgetSystem14postMousePressEhhNS_4core8MsecTimdf",
    0x0377AF4C: "_ZN2ux6wgtsys12WidgetSystem16postMouseReleaseEhhNS_4core8MsecTimdf",
    0x0377AC34: "_ZN10InfraInput11SetCallbackEPiPFviP16_InfraInputEvensf",
    0x0377B640: "_ZN10InfraInput15SetEventKeyListEiP18_InfraInputKeyLisuH",
    0x0377B5D8: "_ZN16infra_wrapper_bb6detail12adf_ext_typeERKNS_17adf_ext_type_in_tERNS_18adf_ext_type_out_tE",
    0x0377B374: "_ZN3MWF8RsrcAcsr7AcquireEPNS_6ObjMsgENS0_8AcqAct_tEb",
    0x0377AE4C: "_ZN3MWF8RsrcAcsr7ReleaseEv",
}

LIBOB5_EXPORTS = (
    "_ZN2ux6wgtsys12WidgetSystem14postMousePressEhhNS_4core8MsecTimdf",
    "_ZN2ux6wgtsys12WidgetSystem13postMouseMoveEhssNS_4core8MsecTimdf",
    "_ZN2ux6wgtsys12WidgetSystem16postMouseReleaseEhhNS_4core8MsecTimdf",
    "_ZN2ux6wgtsys12WidgetSystem15sys_getInstanceFU",
)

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

    # 9. MsecTimdf preferred for all 3 WidgetSystem mouse methods
    for meth in ("postMousePress", "postMouseMove", "postMouseRelease"):
        require(
            f"WidgetSystem" in code and "MsecTimdf" in code and meth in code
            and f"{meth}E" in code and "MsecTimdf" in code,
            f"appFwBoot_g4host.c prefers MsecTimdf for WidgetSystem::{meth}",
        )
        require(
            re.search(
                rf'_ZN2ux6wgtsys12WidgetSystem\d+{re.escape(meth)}E[^"]*MsecTimdf',
                code,
            )
            is not None,
            f"appFwBoot_g4host.c contains mangled MsecTimdf symbol for {meth}",
        )

    # 10. Dynamic libmpr GOT[pthread_create]; no hardcoded 0x00c49994 in non-comment code
    require(
        'find_elf32_got_slot(mpr_base, "pthread_create")' in code,
        'appFwBoot_g4host.c dynamically resolves libmpr GOT pthread_create via find_elf32_got_slot(mpr_base, ...)',
    )
    require(
        "0x00c49994" not in code_nostr.lower() and "0xc49994" not in code_nostr.lower(),
        "appFwBoot_g4host.c has 0 occurrences of hardcoded 0x00c49994 in non-comment code",
    )

    # 11. exp_mpr_log_q 8-byte signature before patching log_q_va (0x007eed8c)
    require(
        "exp_mpr_log_q" in code
        and "0x007eed8cu" in code
        and re.search(
            r"exp_mpr_log_q\[8\]\s*=\s*\{[^}]*0x80u[^}]*0xb5u[^}]*0x00u[^}]*0xafu[^}]*0xbdu[^}]*0xe8u[^}]*0x80u[^}]*0x40u",
            code,
        )
        is not None,
        "appFwBoot_g4host.c checks exp_mpr_log_q 8-byte signature before patching 0x007eed8c",
    )

    # 12. ASTRA_LOG_MAX_BYTES cap + g_astra_debug_verbose gating on TRACE_EVT_POP
    require(
        "ASTRA_LOG_MAX_BYTES" in code and "g_astra_debug_verbose" in code,
        "appFwBoot_g4host.c defines ASTRA_LOG_MAX_BYTES and g_astra_debug_verbose",
    )
    require(
        "TRACE_EVT_POP" in code
        and re.search(
            r"g_astra_debug_verbose\s*\|\|\s*tc\s*<=\s*40u",
            code,
        )
        is not None,
        "appFwBoot_g4host.c gates TRACE_EVT_POP with g_astra_debug_verbose / rate limit",
    )

    # 13. pthread tracker failure-path free
    require(
        "hook_pthread_create_tracker" in code and "if (rc != 0) free(w)" in code,
        "appFwBoot_g4host.c frees wrapper on pthread_create failure (if (rc != 0) free(w))",
    )


def check_bridge_optics_atomics() -> None:
    raw = BRIDGE_OPTICS_H.read_text(encoding="utf-8")
    code = strip_c_comments(raw)
    require("__atomic_add_fetch" in code,
            "g4host_bridge_optics.h uses __atomic_add_fetch counters")
    require("__atomic_exchange_n" in code,
            "g4host_bridge_optics.h uses __atomic_exchange_n on lens broadcast done")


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


def _try_import_elftools():
    try:
        from elftools.elf.elffile import ELFFile  # noqa: F401
        return True
    except ImportError:
        return False


def _elf_dynsym_names(path: Path) -> set[str]:
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as fp:
        elf = ELFFile(fp)
        dyn = elf.get_section_by_name(".dynsym")
        if dyn is None:
            return set()
        return {s.name for s in dyn.iter_symbols() if s.name}


def _elf_got_symbol_map(path: Path, want_offsets: set[int]) -> dict[int, str]:
    from elftools.elf.elffile import ELFFile

    found: dict[int, str] = {}
    with open(path, "rb") as fp:
        elf = ELFFile(fp)
        dyn = elf.get_section_by_name(".dynsym")
        if dyn is None:
            return found
        for sec in elf.iter_sections():
            if not hasattr(sec, "iter_relocations"):
                continue
            for rel in sec.iter_relocations():
                off = rel["r_offset"]
                if off in want_offsets and off not in found:
                    sym = dyn.get_symbol(rel["r_info_sym"])
                    found[off] = sym.name
                    if len(found) == len(want_offsets):
                        return found
    return found


def _elf_has_dyn_reloc_symbol(path: Path, symbol: str) -> bool:
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as fp:
        elf = ELFFile(fp)
        dyn = elf.get_section_by_name(".dynsym")
        if dyn is None:
            return False
        for sec in elf.iter_sections():
            if not hasattr(sec, "iter_relocations"):
                continue
            for rel in sec.iter_relocations():
                sym = dyn.get_symbol(rel["r_info_sym"])
                if sym.name == symbol:
                    return True
    return False


def check_offline_elf_and_firmware() -> None:
    """Offline ELF symbol/GOT + firmware prologue checks (when elftools + local trees exist)."""
    if not _try_import_elftools():
        print("[SKIP] elftools not importable; skipping offline ELF/GOT verification")
        return
    if not OUT.is_dir() or not (ROOT / "firmware").is_dir():
        print("[SKIP] build_out/ or firmware/ missing; skipping offline ELF/GOT verification")
        return

    libob5 = OUT / "libOb5.so"
    appfw = OUT / "appFw.so"
    if libob5.is_file():
        names = _elf_dynsym_names(libob5)
        for sym in LIBOB5_EXPORTS:
            require(sym in names, f"build_out/libOb5.so exports {sym}")
    else:
        print("[SKIP] build_out/libOb5.so missing; skipping libOb5 export checks")

    if appfw.is_file():
        got = _elf_got_symbol_map(appfw, set(APPFW_GOT_EXPECTED))
        for off, sym in APPFW_GOT_EXPECTED.items():
            require(
                got.get(off) == sym,
                f"build_out/appFw.so GOT[0x{off:08x}] == {sym}",
            )
    else:
        print("[SKIP] build_out/appFw.so missing; skipping appFw GOT checks")

    if FW_LIBOBJ.is_file():
        data = FW_LIBOBJ.read_bytes()
        for off, exp in LIBOBJ_PROLOGUES.items():
            actual = data[off : off + 8]
            require(
                actual == exp,
                f"firmware/gen4/lib/libObj.so @0x{off:08x} prologue == {exp.hex()}",
            )
    else:
        print("[SKIP] firmware/gen4/lib/libObj.so missing; skipping prologue checks")

    # firmware/backup/nflasha15.bin:/lib/libmpr.so
    if FW_BACKUP_IMG.is_file():
        sys.path.insert(0, str(ROOT / "tools" / "flash"))
        from ext2_read import Ext2Reader  # noqa: E402

        reader = Ext2Reader(FW_BACKUP_IMG)
        try:
            ino = reader.lookup("/lib/libmpr.so")
            require(ino is not None, "firmware/backup/nflasha15.bin contains /lib/libmpr.so")
            assert ino is not None
            mpr = reader.read_file(ino)
            exp_log_q = bytes.fromhex("80b500afbde88040")
            actual = mpr[0x007EED8C : 0x007EED8C + 8]
            require(
                actual == exp_log_q,
                "backup nflasha15:/lib/libmpr.so @0x007eed8c prologue == 80b500afbde88040",
            )
            # Write to a temp path for elftools reloc scan
            import tempfile

            with tempfile.NamedTemporaryFile(suffix="_libmpr.so", delete=False) as tmp:
                tmp.write(mpr)
                tmp_path = Path(tmp.name)
            try:
                require(
                    _elf_has_dyn_reloc_symbol(tmp_path, "pthread_create"),
                    "backup nflasha15:/lib/libmpr.so has GOT/reloc for pthread_create",
                )
            finally:
                tmp_path.unlink(missing_ok=True)
        finally:
            reader.close()
    else:
        print("[SKIP] firmware/backup/nflasha15.bin missing; skipping libmpr checks")


def main() -> int:
    check_appfwboot_guards()
    check_bridge_optics_atomics()
    check_bridge_media_header()
    check_libobj_shim()
    check_prod_build_and_verify_scripts()
    run_bridge_media_unit_tests()
    check_offline_elf_and_firmware()
    print("[SUCCESS] All ZV-E10 FW 2.03 regression guards passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
