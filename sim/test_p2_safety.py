#!/usr/bin/env python3
"""Phase 2 Verification & Fault-Injection Suite on Unicorn Cortex-M4 (5510 only)."""

import hashlib
import json
import os
import struct
import time

from unicorn.arm_const import UC_ARM_REG_PC

from k360_emu import (
    DEFAULT_GIF_PATH,
    K360Emulator,
    STOCK_FLASH_PATH,
    STOCK_LCD_PATH,
    decode_gif_reference_rgb888,
    rgb888_to_rgb565,
)

PATCHED_BIN_PATH = "/root/k360-fw-patch/build/k360_p2_safety_spim.bin"
GOLDEN_JSON_PATH = "/root/k360-fw-patch/golden/golden_pet_v3.json"
REPORT_PATH = "/root/k360-fw-patch/build/p2_test_report.json"


def _step_mainloop_hook(emu, max_insns=100_000):
    emu.uc.emu_start(0x06E4C | 1, 0x06E50, timeout=0, count=max_insns)
    pc = emu.uc.reg_read(UC_ARM_REG_PC)
    return pc


def _render_frame0_and_check(emu, gif_len, ref_565_frame0):
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.reset_frame_counters()
    emu.call_thumb(0x080E0, r0=0x08E00004, r1=gif_len, r2=1)
    num_images = struct.unpack("<I", emu.uc.mem_read(0x200006B0 + 8, 4))[0]
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(0x080E0, r0=0x08E00004, r1=gif_len, r2=1)
    mismatches = sum(1 for a, b in zip(emu.fb, ref_565_frame0) if a != b)
    fb_sha = hashlib.sha256(struct.pack("<76800H", *emu.fb)).hexdigest()
    return num_images, mismatches, fb_sha


def run_all_tests():
    stock_fw = open(STOCK_LCD_PATH, "rb").read()
    patched_fw = open(PATCHED_BIN_PATH, "rb").read()
    flash = open(STOCK_FLASH_PATH, "rb").read()
    gif_bytes = open(DEFAULT_GIF_PATH, "rb").read()
    golden = json.load(open(GOLDEN_JSON_PATH, "r", encoding="utf-8"))
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)
    ref_565 = [[rgb888_to_rgb565(*px) for px in f] for f in ref_frames]

    results = {}
    t_start = time.time()

    # =========================================================================
    # TEST 1: Cold Boot + WDT Init + Main-Loop Heartbeat
    # =========================================================================
    emu = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01)
    boot_info = emu.boot_to_main_loop()
    mb_boot = emu.read_safety_mailbox()
    assert mb_boot["checksum_ok"], f"Bad mailbox checksum after cold boot: {mb_boot}"
    assert mb_boot["safe_mode"] == 0
    assert mb_boot["boot_fail_count"] == 1
    assert mb_boot["boot_healthy"] == 0
    assert emu.wdt_enabled is True
    assert emu.wdt_rsten is True
    assert emu.wdt_toutsel == 7
    assert emu.reg_unlocked is False
    assert emu.cdinval_count >= 1
    assert mb_boot["spim_inval_count"] >= 1

    # Step main-loop hook once at 0x06E4C..0x06E50
    pc_after = _step_mainloop_hook(emu)
    assert pc_after == 0x06E50, f"Main-loop hook did not return to 0x06E50 (PC=0x{pc_after:05X})"
    mb_loop = emu.read_safety_mailbox()
    assert mb_loop["checksum_ok"]
    assert mb_loop["boot_healthy"] == 1
    assert mb_loop["boot_fail_count"] == 0
    assert mb_loop["wdt_kicks"] >= 1
    assert emu.wdt_reset_count >= 2  # arm + pre_dmm/loop feed
    assert emu.reg_unlocked is False

    # Verify 500ms rate-limiter: immediate second call must NOT trigger extra WDT kick
    kicks_before_imm = mb_loop["wdt_kicks"]
    assert _step_mainloop_hook(emu) == 0x06E50
    assert emu.read_safety_mailbox()["wdt_kicks"] == kicks_before_imm, "Rate-limiter failed on immediate poll!"

    # Advance 0x20000420 (+500 ms) and confirm WDT->RSTCNT = 0x5AA5 triggers +1 kick
    cur_tick = struct.unpack("<I", emu.uc.mem_read(0x20000420, 4))[0]
    emu.uc.mem_write(0x20000420, struct.pack("<I", (cur_tick + 500) & 0xFFFFFFFF))
    assert _step_mainloop_hook(emu) == 0x06E50
    mb_after_500 = emu.read_safety_mailbox()
    assert mb_after_500["wdt_kicks"] == kicks_before_imm + 1, "Expected WDT kick after 500ms tick advance!"

    results["test1_cold_boot_wdt"] = {
        "passed": True,
        "boot_insns": boot_info["boot_insns"],
        "madctl": f"0x{boot_info['madctl']:02X}",
        "boot_fail_before_loop": mb_boot["boot_fail_count"],
        "boot_fail_after_loop": mb_loop["boot_fail_count"],
        "boot_healthy": mb_loop["boot_healthy"],
        "wdt_enabled": emu.wdt_enabled,
        "wdt_rsten": emu.wdt_rsten,
        "wdt_toutsel": emu.wdt_toutsel,
        "wdt_kicks_after_500ms": mb_after_500["wdt_kicks"],
        "rate_limiter_verified": True,
        "cdinval_count": emu.cdinval_count,
    }
    print("[PASS] Test 1: Cold boot + WDT Init + 500ms Rate-Limited Heartbeat")

    # =========================================================================
    # TEST 2: 20-Frame Pixel-Exact Golden Regression + WDT Heartbeat
    # =========================================================================
    emu2 = K360Emulator(
        patched_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        rststs_init=0x01,
        wdt_timeout_insns=15_000_000,
    )
    emu2.boot_to_main_loop()
    assert _step_mainloop_hook(emu2) == 0x06E50

    emu2.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    total_mismatches = 0
    for fi in range(len(ref_565)):
        emu2.reset_frame_counters()
        if fi == 0:
            emu2.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
        emu2.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        emu2.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
        mm = sum(1 for a, b in zip(emu2.fb, ref_565[fi]) if a != b)
        total_mismatches += mm
        fb_sha = hashlib.sha256(struct.pack("<76800H", *emu2.fb)).hexdigest()
        assert mm == 0, f"Test 2 Frame #{fi} mismatch={mm}"
        assert fb_sha == golden["frames"][fi]["fb_sha256"], f"Frame #{fi} SHA mismatch!"
        cur_t2 = struct.unpack("<I", emu2.uc.mem_read(0x20000420, 4))[0]
        emu2.uc.mem_write(0x20000420, struct.pack("<I", (cur_t2 + 500) & 0xFFFFFFFF))
        assert _step_mainloop_hook(emu2) == 0x06E50
        assert not emu2.wdt_timed_out, f"WDT unexpectedly timed out on frame {fi}"

    mb_t2 = emu2.read_safety_mailbox()
    results["test2_20frame_golden_regression"] = {
        "passed": True,
        "frames": len(ref_565),
        "total_mismatch_pixels": total_mismatches,
        "wdt_timed_out": emu2.wdt_timed_out,
        "wdt_kicks": mb_t2["wdt_kicks"],
    }
    print(f"[PASS] Test 2: 20-Frame Pixel-Exact Regression (mismatches=0, wdt_kicks={mb_t2['wdt_kicks']})")

    # =========================================================================
    # TEST 3: Patch 1 SPIM 32 KB Stale Cache Bug (Stock FAIL vs Patched PASS)
    # =========================================================================
    stale_off1_payload = struct.pack("<I", 131468) + flash[0x0C0000 : 0x0C0000 + 131468]
    real_pet_payload = struct.pack("<I", len(gif_bytes)) + gif_bytes

    emu_stk = K360Emulator(stock_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_stk.boot_to_main_loop()
    emu_stk.stage_stale_cache_overwrite(0x00E00000, real_pet_payload, stale_off1_payload)
    emu_stk.call_thumb(0x075A4, r0=0, r1=0x0B000000, r2=8)
    n_stk, mm_stk, _ = _render_frame0_and_check(emu_stk, len(gif_bytes), ref_565[0])
    assert emu_stk.cdinval_count == 0
    assert n_stk != 20 or mm_stk > 0, "Expected stock firmware to suffer stale SPIM cache bug!"

    emu_pat = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_pat.boot_to_main_loop()
    assert _step_mainloop_hook(emu_pat) == 0x06E50
    cd_before = emu_pat.cdinval_count
    emu_pat.stage_stale_cache_overwrite(0x00E00000, real_pet_payload, stale_off1_payload)
    emu_pat.call_thumb(0x075A4, r0=0, r1=0x0B000000, r2=8)
    n_pat, mm_pat, sha_pat = _render_frame0_and_check(emu_pat, len(gif_bytes), ref_565[0])
    mb_t3 = emu_pat.read_safety_mailbox()
    assert emu_pat.cdinval_count == cd_before + 1
    assert n_pat == 20 and mm_pat == 0
    assert sha_pat == golden["frames"][0]["fb_sha256"]

    results["test3_spim_cache_invalidate"] = {
        "passed": True,
        "stock_cdinval": emu_stk.cdinval_count,
        "stock_stale_num_images": n_stk,
        "stock_mismatch_pixels": mm_stk,
        "patched_cdinval": emu_pat.cdinval_count,
        "patched_spim_inval_count": mb_t3["spim_inval_count"],
        "patched_num_images": n_pat,
        "patched_mismatch_pixels": mm_pat,
    }
    print(
        f"[PASS] Test 3: SPIM Stale Cache Bug (Stock NumImages={n_stk}, mm={mm_stk} -> Patched NumImages={n_pat}, mm=0)"
    )

    # =========================================================================
    # TEST 4: Fault Injection A — Infinite Hang -> WDT Reset -> Auto Safe Mode
    # =========================================================================
    emu_h = K360Emulator(
        patched_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        rststs_init=0x01,
    )
    emu_h.boot_to_main_loop()
    assert _step_mainloop_hook(emu_h) == 0x06E50
    # Tighten simulated WDT timeout right before injecting infinite hang loop
    emu_h.wdt_timeout_insns = 50_000
    emu_h.wdt_ticks_since_kick = 0
    # Inject infinite loop (b .) into SRAM without feeding WDT
    hang_addr = 0x20027F20
    emu_h.uc.mem_write(hang_addr, b"\xFE\xE7")
    emu_h.uc.emu_start(hang_addr | 1, 0, timeout=0, count=200_000)
    assert emu_h.wdt_timed_out is True, "Hang loop did not trigger WDT timeout!"

    emu_h_saf = emu_h.clone_warm_reset(rststs=0x04)  # WDTRF
    emu_h_saf.boot_to_main_loop()
    mb_t4 = emu_h_saf.read_safety_mailbox()
    assert mb_t4["checksum_ok"]
    assert mb_t4["safe_mode"] == 1
    assert mb_t4["last_fault_kind"] == 1
    assert mb_t4["last_rststs"] == 0x04
    assert emu_h_saf.wdt_enabled is False
    # Verify custom patch bypassed in Safe Mode
    emu_h_saf.call_thumb(0x075A4, r0=0, r1=0x0B000000, r2=8)
    assert emu_h_saf.cdinval_count == 0
    assert emu_h_saf.read_safety_mailbox()["spim_inval_count"] == 0
    assert _step_mainloop_hook(emu_h_saf) == 0x06E50
    assert emu_h_saf.wdt_enabled is False
    n_t4, mm_t4, _ = _render_frame0_and_check(emu_h_saf, len(gif_bytes), ref_565[0])
    assert n_t4 == 20 and mm_t4 == 0

    results["test4_hang_wdt_safemode"] = {
        "passed": True,
        "wdt_timed_out": True,
        "safe_mode": mb_t4["safe_mode"],
        "last_fault_kind": mb_t4["last_fault_kind"],
        "wdt_enabled_in_safemode": emu_h_saf.wdt_enabled,
        "cdinval_bypassed": emu_h_saf.cdinval_count == 0,
        "frame0_mismatches": mm_t4,
    }
    print("[PASS] Test 4: Hang -> WDT Reset -> Auto Safe Mode")

    # =========================================================================
    # TEST 5: Fault Injection B — HardFault -> SYSRESETREQ -> Auto Safe Mode
    # =========================================================================
    emu_f = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_f.boot_to_main_loop()
    assert _step_mainloop_hook(emu_f) == 0x06E50
    ok_hf = emu_f.inject_hardfault(
        fault_pc=0x0002D123,
        fault_lr=0x00006E51,
        cfsr=0x00008200,
        bfar=0xBAD00000,
    )
    assert ok_hf is True and emu_f.sysresetreq_count == 1
    assert emu_f.wdt_enabled is False
    mb_pre = emu_f.read_safety_mailbox()
    assert mb_pre["checksum_ok"]
    assert mb_pre["safe_mode"] == 1
    assert mb_pre["last_fault_kind"] == 2
    assert mb_pre["fault_pc"] == 0x0002D123
    assert mb_pre["fault_lr"] == 0x00006E51
    assert mb_pre["fault_cfsr"] == 0x00008200
    assert mb_pre["fault_bfar"] == 0xBAD00000

    emu_f_saf = emu_f.clone_warm_reset(rststs=0x20)  # SYSRF
    emu_f_saf.boot_to_main_loop()
    mb_t5 = emu_f_saf.read_safety_mailbox()
    assert mb_t5["checksum_ok"]
    assert mb_t5["safe_mode"] == 1
    assert mb_t5["last_fault_kind"] == 2
    assert mb_t5["fault_pc"] == 0x0002D123
    assert mb_t5["fault_cfsr"] == 0x00008200
    assert emu_f_saf.wdt_enabled is False
    n_t5, mm_t5, _ = _render_frame0_and_check(emu_f_saf, len(gif_bytes), ref_565[0])
    assert n_t5 == 20 and mm_t5 == 0

    results["test5_hardfault_safemode"] = {
        "passed": True,
        "sysresetreq_count": emu_f.sysresetreq_count,
        "safe_mode": mb_t5["safe_mode"],
        "last_fault_kind": mb_t5["last_fault_kind"],
        "fault_pc": f"0x{mb_t5['fault_pc']:08X}",
        "fault_lr": f"0x{mb_t5['fault_lr']:08X}",
        "fault_cfsr": f"0x{mb_t5['fault_cfsr']:08X}",
        "fault_bfar": f"0x{mb_t5['fault_bfar']:08X}",
        "wdt_enabled_in_safemode": emu_f_saf.wdt_enabled,
        "frame0_mismatches": mm_t5,
    }
    print("[PASS] Test 5: HardFault -> SYSRESETREQ -> Auto Safe Mode")

    # =========================================================================
    # TEST 6: Fault Injection C — 3x Consecutive Early Boot Fails -> Auto Safe Mode
    # =========================================================================
    emu_b = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01)
    emu_b.boot_to_main_loop()  # Boot 1 stops before main loop -> boot_fail_count=1
    assert emu_b.read_safety_mailbox()["boot_fail_count"] == 1
    assert emu_b.read_safety_mailbox()["safe_mode"] == 0

    emu_b = emu_b.clone_warm_reset(rststs=0x20)
    emu_b.boot_to_main_loop()  # Boot 2 -> boot_fail_count=2
    assert emu_b.read_safety_mailbox()["boot_fail_count"] == 2
    assert emu_b.read_safety_mailbox()["safe_mode"] == 0

    emu_b = emu_b.clone_warm_reset(rststs=0x20)
    emu_b.boot_to_main_loop()  # Boot 3 -> boot_fail_count=3
    assert emu_b.read_safety_mailbox()["boot_fail_count"] == 3
    assert emu_b.read_safety_mailbox()["safe_mode"] == 0

    emu_b = emu_b.clone_warm_reset(rststs=0x20)
    emu_b.boot_to_main_loop()  # Boot 4 sees boot_fail_count>=3 -> forces Safe Mode!
    mb_t6 = emu_b.read_safety_mailbox()
    assert mb_t6["checksum_ok"]
    assert mb_t6["safe_mode"] == 1
    assert mb_t6["last_fault_kind"] == 3
    assert mb_t6["boot_fail_count"] == 3
    assert emu_b.wdt_enabled is False
    n_t6, mm_t6, _ = _render_frame0_and_check(emu_b, len(gif_bytes), ref_565[0])
    assert n_t6 == 20 and mm_t6 == 0

    results["test6_bootloop_3x_safemode"] = {
        "passed": True,
        "safe_mode": mb_t6["safe_mode"],
        "last_fault_kind": mb_t6["last_fault_kind"],
        "boot_fail_count": mb_t6["boot_fail_count"],
        "wdt_enabled_in_safemode": emu_b.wdt_enabled,
        "frame0_mismatches": mm_t6,
    }
    print("[PASS] Test 6: 3x Early Boot Fails -> Auto Safe Mode")

    # =========================================================================
    # TEST 7: LDROM ISP Recovery (0x5A 0xA5 0xFA 0x00) in Normal AND Safe Mode
    # =========================================================================
    def _verify_ldrom_recovery(emu_target, mode_name):
        pkt = b"\x5A\xA5\xFA\x00" + b"\x00" * 64
        emu_target.uc.mem_write(0x20000738, pkt)
        emu_target.uc.mem_write(0x20000335, b"\x00")
        emu_target.uc.mem_write(0x2000032C, b"\x01")
        emu_target.ldrom_boot_requested = False
        emu_target.wdt_enabled_at_ldrom_entry = None
        emu_target.uc.emu_start(0x06E4C | 1, 0x06E50, timeout=0, count=100_000)
        assert emu_target.ldrom_boot_requested is True, f"{mode_name}: CPURST/LDROM not triggered!"
        assert emu_target.wdt_enabled_at_ldrom_entry is False, (
            f"{mode_name}: CRITICAL WDT still enabled on LDROM CPURST!"
        )
        assert emu_target.wdt_enabled is False
        mb_isp = emu_target.read_safety_mailbox()
        assert mb_isp["checksum_ok"]
        assert mb_isp["safe_mode"] == 0
        assert mb_isp["boot_fail_count"] == 0
        assert mb_isp["last_fault_kind"] == 0

    # Normal Mode LDROM test
    emu_n = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_n.boot_to_main_loop()
    assert emu_n.wdt_enabled is True
    _verify_ldrom_recovery(emu_n, "NormalMode")

    # Safe Mode LDROM test (using Fault-Injected Safe Mode instance emu_h_saf)
    assert emu_h_saf.read_safety_mailbox()["safe_mode"] == 1
    _verify_ldrom_recovery(emu_h_saf, "SafeMode")

    results["test7_ldrom_isp_recovery"] = {
        "passed": True,
        "normal_mode_ldrom_requested": True,
        "normal_mode_wdt_enabled_at_ldrom_entry": False,
        "safe_mode_ldrom_requested": True,
        "safe_mode_wdt_enabled_at_ldrom_entry": False,
    }
    print("[PASS] Test 7: LDROM ISP Recovery (Normal + Safe Mode, WDT disarmed before CPURST)")

    elapsed = round(time.time() - t_start, 2)
    report = {
        "elapsed_sec": elapsed,
        "all_passed": True,
        "tests": results,
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nALL 7 PHASE 2 TESTS PASSED in {elapsed:.2f}s -> saved {REPORT_PATH}")


if __name__ == "__main__":
    run_all_tests()
