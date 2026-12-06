#!/usr/bin/env python3
"""Phase 3 Verification, Speedup Benchmark & Fault-Injection Suite on Unicorn Cortex-M4 (5510 only)."""

import hashlib
import json
import struct
import time

from unicorn import UC_HOOK_CODE, arm_const as _uc_arm_const
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R4,
    UC_ARM_REG_SP,
)

from k360_emu import (
    DEFAULT_GIF_PATH,
    K360Emulator,
    STOCK_FLASH_PATH,
    STOCK_LCD_PATH,
    decode_gif_reference_rgb888,
    rgb888_to_rgb565,
)

PATCHED_BIN_PATH = "/root/k360-fw-patch/build/k360_p3_perf.bin"
META_JSON_PATH = "/root/k360-fw-patch/build/k360_p3_meta.json"
GOLDEN_JSON_PATH = "/root/k360-fw-patch/golden/golden_pet_v3.json"
REPORT_PATH = "/root/k360-fw-patch/build/p3_test_report.json"

P3_PERF_MAGIC = 0xA55A0001
_UC_PRIMASK_REG = getattr(_uc_arm_const, "UC_ARM_REG_PRIMASK", None)


def _step_mainloop_hook(emu, max_insns=100_000):
    emu.uc.emu_start(0x06E4C | 1, 0x06E50, timeout=0, count=max_insns)
    return emu.uc.reg_read(UC_ARM_REG_PC)


def _render_frame0_and_check(emu, gif_addr, gif_len, ref_565_frame0):
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.reset_frame_counters()
    emu.call_thumb(0x080E0, r0=gif_addr, r1=gif_len, r2=1)
    num_images = struct.unpack("<I", emu.uc.mem_read(0x200006B0 + 8, 4))[0]
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(0x080E0, r0=gif_addr, r1=gif_len, r2=1)
    mismatches = sum(1 for a, b in zip(emu.fb, ref_565_frame0) if a != b)
    fb_sha = hashlib.sha256(struct.pack("<76800H", *emu.fb)).hexdigest()
    return num_images, mismatches, fb_sha


def _measure_3frame_pacing_ticks(emu, gif_len, period_insns):
    """Run 3 consecutive frames in a native ARM main-loop + TMR1 pacing harness; return total ticks to 4th trigger."""
    emu.tmr1_period_insns = None
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.call_thumb(0x080E0, r0=0x08E00004, r1=gif_len, r2=1)

    idle_addr = 0x20027F30
    # ldr r0, [r4]; cmp r0, #0; beq idle_addr
    emu.uc.mem_write(idle_addr, b"\x20\x68\x00\x28\xFC\xD0\x00\xBF")

    emu.reset_frame_counters()
    emu.tmr1_period_insns = period_insns
    emu._tmr1_insn_accum = 0
    emu.uc.mem_write(0x200006CC, struct.pack("<I", 3))
    emu.uc.mem_write(0x200000B8, b"\x00\x00\x00\x00")
    emu.uc.mem_write(0x200000BC, b"\x01\x00\x00\x00")

    for _ in range(3):
        bc = struct.unpack("<I", emu.uc.mem_read(0x200000BC, 4))[0]
        if bc == 0:
            emu.uc.reg_write(UC_ARM_REG_R4, 0x200000BC)
            emu.uc.emu_start(idle_addr | 1, idle_addr + 6, timeout=0, count=30_000_000)
            assert emu.uc.reg_read(UC_ARM_REG_PC) == idle_addr + 6, "3-frame idle wait stalled!"
        emu.call_thumb(0x080E0, r0=0x08E00004, r1=gif_len, r2=1)

    # Wait until the 4th frame becomes due so all 3 frame render+delay cycles are measured
    if struct.unpack("<I", emu.uc.mem_read(0x200000BC, 4))[0] == 0:
        emu.uc.reg_write(UC_ARM_REG_R4, 0x200000BC)
        emu.uc.emu_start(idle_addr | 1, idle_addr + 6, timeout=0, count=30_000_000)
        assert emu.uc.reg_read(UC_ARM_REG_PC) == idle_addr + 6, "Final 3-frame boundary stalled!"

    return emu.tmr1_ticks, emu.insn_count


def _run_sequence(emu, gif_addr, gif_len, n_frames, ref_565=None, feed_wdt=False):
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    records = []
    for fi in range(n_frames):
        emu.reset_frame_counters()
        if fi == 0:
            emu.call_thumb(0x080E0, r0=gif_addr, r1=gif_len, r2=1)
        emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        emu.call_thumb(0x080E0, r0=gif_addr, r1=gif_len, r2=1)
        mm = sum(1 for a, b in zip(emu.fb, ref_565[fi]) if a != b) if ref_565 is not None else 0
        fb_sha = hashlib.sha256(struct.pack("<76800H", *emu.fb)).hexdigest()
        records.append(
            {
                "frame": fi,
                "fb_sha256": fb_sha,
                "spi2_tx_bytes": emu.spi2_tx_bytes,
                "busy_polls": emu.busy_polls,
                "spi2_txfull_waits": emu.spi2_txfull_waits,
                "spi2_busy_waits": emu.spi2_busy_waits,
                "spi2_rxfbclr_count": emu.spi2_rxfbclr_count,
                "spi2_rxovif_clears": emu.spi2_rxovif_clears,
                "insn_count": emu.insn_count,
                "mismatch_pixels": mm,
            }
        )
        if feed_wdt:
            cur_t = struct.unpack("<I", emu.uc.mem_read(0x20000420, 4))[0]
            emu.uc.mem_write(0x20000420, struct.pack("<I", (cur_t + 500) & 0xFFFFFFFF))
            assert _step_mainloop_hook(emu) == 0x06E50
            assert not emu.wdt_timed_out, f"WDT unexpectedly timed out on frame {fi}"
    return records


def run_all_tests():
    stock_fw = open(STOCK_LCD_PATH, "rb").read()
    patched_fw = open(PATCHED_BIN_PATH, "rb").read()
    meta = json.load(open(META_JSON_PATH, "r", encoding="utf-8"))
    flash = open(STOCK_FLASH_PATH, "rb").read()
    gif_bytes = open(DEFAULT_GIF_PATH, "rb").read()
    golden = json.load(open(GOLDEN_JSON_PATH, "r", encoding="utf-8"))
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)
    ref_565 = [[rgb888_to_rgb565(*px) for px in f] for f in ref_frames]

    results = {}
    t_start = time.time()

    # =========================================================================
    # TEST 1: Cold Boot + Splash Dual Gate + Mainloop Activation
    # =========================================================================
    emu = K360Emulator(
        patched_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        rststs_init=0x01,
        simulate_spi2_fifo=True,
    )
    boot_info = emu.boot_to_main_loop()
    mb_boot = emu.read_safety_mailbox()
    p3_boot = emu.read_p3_telemetry()
    assert mb_boot["checksum_ok"]
    assert mb_boot["safe_mode"] == 0
    assert mb_boot["boot_fail_count"] == 1
    assert mb_boot["boot_healthy"] == 0
    assert emu.wdt_enabled is True
    assert p3_boot["perf_active"] == 0
    assert p3_boot["patch2_frames"] == 0
    assert p3_boot["patch3a_calls"] == 0
    assert p3_boot["patch3a_bytes"] == 0

    # Splash Show_GIF must keep P3_PERF_ACTIVE == 0 and run via stock fallback
    splash_fn = int(meta["symbols"]["safety_splash_show_gif"], 16)
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.reset_frame_counters()
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    splash_mm = sum(1 for a, b in zip(emu.fb, ref_565[0]) if a != b)
    assert splash_mm == 0, f"Splash fallback pixel mismatch: {splash_mm}"
    assert struct.unpack("<I", emu.uc.mem_read(0x200000BC, 4))[0] == 0
    p3_splash = emu.read_p3_telemetry()
    assert p3_splash["perf_active"] == 0
    assert p3_splash["patch2_frames"] == 0
    assert p3_splash["patch3a_calls"] == 0
    assert emu.spi2_rxfbclr_count == 0

    # Entering main-loop hook marks boot_healthy=1 and unlocks P3_PERF_MAGIC
    assert _step_mainloop_hook(emu) == 0x06E50
    mb_loop = emu.read_safety_mailbox()
    p3_loop = emu.read_p3_telemetry()
    assert mb_loop["checksum_ok"]
    assert mb_loop["boot_healthy"] == 1
    assert mb_loop["boot_fail_count"] == 0
    assert p3_loop["perf_active"] == P3_PERF_MAGIC

    results["test1_cold_boot_dual_gate"] = {
        "passed": True,
        "boot_insns": boot_info["boot_insns"],
        "splash_perf_active": p3_splash["perf_active"],
        "splash_patch2_frames": p3_splash["patch2_frames"],
        "splash_patch3a_calls": p3_splash["patch3a_calls"],
        "splash_frame0_mismatches": splash_mm,
        "mainloop_perf_active": f"0x{p3_loop['perf_active']:08X}",
        "boot_healthy": mb_loop["boot_healthy"],
    }
    print("[PASS] Test 1: Cold Boot + Splash Dual-Gate + Mainloop Perf Activation")

    # =========================================================================
    # TEST 2: 20-Frame FIFO Model + Golden Pixel Regression vs Stock Baseline
    # =========================================================================
    emu_stk_fifo = K360Emulator(
        stock_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        simulate_spi2_fifo=True,
    )
    emu_stk_fifo.boot_to_main_loop()
    stk_5f = _run_sequence(emu_stk_fifo, 0x08E00004, len(gif_bytes), 5, ref_565=ref_565)
    assert all(r["mismatch_pixels"] == 0 for r in stk_5f)

    emu2 = K360Emulator(
        patched_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        rststs_init=0x01,
        wdt_timeout_insns=25_000_000,
        simulate_spi2_fifo=True,
    )
    emu2.boot_to_main_loop()
    assert _step_mainloop_hook(emu2) == 0x06E50
    p3_20f = _run_sequence(emu2, 0x08E00004, len(gif_bytes), len(ref_565), ref_565=ref_565, feed_wdt=True)

    for fi, rec in enumerate(p3_20f):
        assert rec["mismatch_pixels"] == 0, f"Test 2 Frame #{fi} mismatch={rec['mismatch_pixels']}"
        assert rec["fb_sha256"] == golden["frames"][fi]["fb_sha256"], f"Frame #{fi} SHA mismatch!"
        assert emu2.spi2_rx_fifo_level == 0, f"RX FIFO not empty after frame {fi}"
        assert emu2.spi2_rxovif is False, f"RXOVIF left set after frame {fi}"

    p3_t2 = emu2.read_p3_telemetry()
    total_txfull_waits = sum(r["spi2_txfull_waits"] for r in p3_20f)
    total_rxfbclr = sum(r["spi2_rxfbclr_count"] for r in p3_20f)
    total_rxovif_clears = sum(r["spi2_rxovif_clears"] for r in p3_20f)
    assert p3_t2["patch2_frames"] == 20
    assert p3_t2["patch3a_calls"] > 50000
    assert total_txfull_waits > 0
    assert total_rxfbclr == p3_t2["patch3a_calls"]
    assert total_rxovif_clears == p3_t2["patch3a_calls"]

    stk_5f_avg_polls = sum(r["busy_polls"] for r in stk_5f) / 5
    p3_5f_avg_polls = sum(r["busy_polls"] for r in p3_20f[:5]) / 5
    stk_5f_avg_insns = sum(r["insn_count"] for r in stk_5f) / 5
    p3_5f_avg_insns = sum(r["insn_count"] for r in p3_20f[:5]) / 5
    p3_20f_avg_polls = sum(r["busy_polls"] for r in p3_20f) / 20
    p3_20f_avg_insns = sum(r["insn_count"] for r in p3_20f) / 20

    results["test2_20frame_fifo_golden_regression"] = {
        "passed": True,
        "frames": len(p3_20f),
        "total_mismatch_pixels": 0,
        "patch2_frames": p3_t2["patch2_frames"],
        "patch3a_calls": p3_t2["patch3a_calls"],
        "patch3a_bytes": p3_t2["patch3a_bytes"],
        "total_spi2_txfull_waits": total_txfull_waits,
        "total_rxfbclr_count": total_rxfbclr,
        "final_rx_fifo_level": emu2.spi2_rx_fifo_level,
        "final_rxovif": emu2.spi2_rxovif,
        "stock_5f_avg_busy_polls": round(stk_5f_avg_polls, 1),
        "p3_5f_avg_busy_polls": round(p3_5f_avg_polls, 1),
        "busy_poll_reduction_ratio": round(stk_5f_avg_polls / p3_5f_avg_polls, 2),
        "stock_5f_avg_insns": round(stk_5f_avg_insns, 1),
        "p3_5f_avg_insns": round(p3_5f_avg_insns, 1),
        "insns_saved_per_frame_5f": round(stk_5f_avg_insns - p3_5f_avg_insns, 1),
        "insn_speedup_ratio": round(stk_5f_avg_insns / p3_5f_avg_insns, 2),
        "note_busy_polls": "Raw STATUS read count rises slightly because TXFULL poll is 3 insns vs Stock 5 insns per 24-insn byte window.",
        "p3_20f_avg_busy_polls": round(p3_20f_avg_polls, 1),
        "p3_20f_avg_insns": round(p3_20f_avg_insns, 1),
        "p3_frame0_insns": p3_20f[0]["insn_count"],
        "p3_frame1_insns": p3_20f[1]["insn_count"],
        "stock_frame0_insns": stk_5f[0]["insn_count"],
        "stock_frame0_busy_polls": stk_5f[0]["busy_polls"],
        "p3_frame0_busy_polls": p3_20f[0]["busy_polls"],
    }
    print(
        f"[PASS] Test 2: 20-Frame FIFO Regression (mm=0, polls {stk_5f_avg_polls:.0f}->{p3_5f_avg_polls:.0f} "
        f"[{stk_5f_avg_polls/p3_5f_avg_polls:.2f}x], insns {stk_5f_avg_insns:.0f}->{p3_5f_avg_insns:.0f} "
        f"[{stk_5f_avg_insns/p3_5f_avg_insns:.2f}x])"
    )

    # =========================================================================
    # TEST 3: Official Animation #1 (480 B Line Bursts on Frame 0) Speedup
    # =========================================================================
    off1_len = 131468
    emu_off_stk = K360Emulator(stock_fw, spiflash_bytes=flash, simulate_spi2_fifo=True)
    emu_off_stk.boot_to_main_loop()
    off_stk_5f = _run_sequence(emu_off_stk, 0x080C0000, off1_len, 5)

    emu_off_p3 = K360Emulator(patched_fw, spiflash_bytes=flash, simulate_spi2_fifo=True)
    emu_off_p3.boot_to_main_loop()
    assert _step_mainloop_hook(emu_off_p3) == 0x06E50
    off_p3_5f = _run_sequence(emu_off_p3, 0x080C0000, off1_len, 5)

    for fi in range(5):
        assert off_p3_5f[fi]["fb_sha256"] == off_stk_5f[fi]["fb_sha256"], (
            f"Official #1 Frame #{fi} SHA mismatch!"
        )
    assert off_p3_5f[0]["spi2_txfull_waits"] > 0

    off_stk_f0_polls = off_stk_5f[0]["busy_polls"]
    off_p3_f0_polls = off_p3_5f[0]["busy_polls"]
    off_stk_f0_insns = off_stk_5f[0]["insn_count"]
    off_p3_f0_insns = off_p3_5f[0]["insn_count"]
    off_stk_avg_polls = sum(r["busy_polls"] for r in off_stk_5f) / 5
    off_p3_avg_polls = sum(r["busy_polls"] for r in off_p3_5f) / 5
    off_stk_avg_insns = sum(r["insn_count"] for r in off_stk_5f) / 5
    off_p3_avg_insns = sum(r["insn_count"] for r in off_p3_5f) / 5

    results["test3_official_anim1_480b_bursts"] = {
        "passed": True,
        "frames": 5,
        "sha_match_all_5": True,
        "stock_f0_busy_polls": off_stk_f0_polls,
        "p3_f0_busy_polls": off_p3_f0_polls,
        "f0_busy_poll_reduction_ratio": round(off_stk_f0_polls / off_p3_f0_polls, 2),
        "stock_f0_insns": off_stk_f0_insns,
        "p3_f0_insns": off_p3_f0_insns,
        "f0_insns_saved": off_stk_f0_insns - off_p3_f0_insns,
        "f0_insn_speedup_ratio": round(off_stk_f0_insns / off_p3_f0_insns, 2),
        "stock_5f_avg_busy_polls": round(off_stk_avg_polls, 1),
        "p3_5f_avg_busy_polls": round(off_p3_avg_polls, 1),
        "stock_5f_avg_insns": round(off_stk_avg_insns, 1),
        "p3_5f_avg_insns": round(off_p3_avg_insns, 1),
        "p3_f0_txfull_waits": off_p3_5f[0]["spi2_txfull_waits"],
        "p3_f0_rxfbclr_count": off_p3_5f[0]["spi2_rxfbclr_count"],
    }
    print(
        f"[PASS] Test 3: Official Anim #1 F0 (polls {off_stk_f0_polls}->{off_p3_f0_polls} "
        f"[{off_stk_f0_polls/off_p3_f0_polls:.2f}x], insns {off_stk_f0_insns:,}->{off_p3_f0_insns:,} "
        f"[{off_stk_f0_insns/off_p3_f0_insns:.2f}x])"
    )

    # =========================================================================
    # TEST 4: Patch 2 Show_GIF TMR1 Pacing Fix (Overrun & Under-Budget Proof)
    # =========================================================================
    p3_f0_insns = p3_20f[0]["insn_count"]
    p3_f1_insns = p3_20f[1]["insn_count"]
    overrun_period = max(40_000, p3_f0_insns // 50)     # 30ms (30 ticks) < 60% of Frame 0 insns
    under_period = max(150_000, (p3_f1_insns * 3) // 50)  # 50ms (50 ticks) ~= 3x Frame 1 insns

    # 4A: Stock Overrun -> post-draw clobber clears 0x200000BC == 0 (Half-FPS Bug)
    emu_4a = K360Emulator(stock_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, simulate_spi2_fifo=True)
    emu_4a.boot_to_main_loop()
    emu_4a.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_4a.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu_4a.uc.mem_write(0x200006CC, struct.pack("<I", 3))
    emu_4a.uc.mem_write(0x200000B8, struct.pack("<I", 0))
    emu_4a.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_4a.reset_frame_counters()
    emu_4a.tmr1_period_insns = overrun_period
    emu_4a._tmr1_insn_accum = 0
    emu_4a.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    stk_overrun_bc = struct.unpack("<I", emu_4a.uc.mem_read(0x200000BC, 4))[0]
    assert emu_4a.tmr1_ticks >= 30
    assert stk_overrun_bc == 0, f"Expected stock half-FPS clobber (BC==0), got {stk_overrun_bc}"

    # 4B: Phase 3 Normal Mode Overrun -> pre-draw atomic clear preserves overrun BC == 1
    emu_4b = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, simulate_spi2_fifo=True)
    emu_4b.boot_to_main_loop()
    assert _step_mainloop_hook(emu_4b) == 0x06E50
    emu_4b.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_4b.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu_4b.uc.mem_write(0x200006CC, struct.pack("<I", 3))
    emu_4b.uc.mem_write(0x200000B8, struct.pack("<I", 0))
    emu_4b.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_4b.reset_frame_counters()
    emu_4b.tmr1_period_insns = overrun_period
    emu_4b._tmr1_insn_accum = 0
    emu_4b.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    p3_overrun_bc = struct.unpack("<I", emu_4b.uc.mem_read(0x200000BC, 4))[0]
    p3_overrun_ticks = emu_4b.tmr1_ticks
    primask_after = emu_4b.uc.reg_read(_UC_PRIMASK_REG) if _UC_PRIMASK_REG is not None else 0
    assert p3_overrun_ticks >= 30
    assert p3_overrun_bc == 1, f"Expected P3 overrun preserved (BC==1), got {p3_overrun_bc}"
    assert primask_after == 0, f"PRIMASK left masked: {primask_after}"

    # 4C: Phase 3 Splash Mode Overrun -> dual gate runs stock fallback (BC == 0)
    emu_4c = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, simulate_spi2_fifo=True)
    emu_4c.boot_to_main_loop()
    emu_4c.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_4c.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu_4c.uc.mem_write(0x200006CC, struct.pack("<I", 3))
    emu_4c.uc.mem_write(0x200000B8, struct.pack("<I", 0))
    emu_4c.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_4c.reset_frame_counters()
    emu_4c.tmr1_period_insns = overrun_period
    emu_4c._tmr1_insn_accum = 0
    emu_4c.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    splash_overrun_bc = struct.unpack("<I", emu_4c.uc.mem_read(0x200000BC, 4))[0]
    assert splash_overrun_bc == 0
    assert emu_4c.read_p3_telemetry()["patch2_frames"] == 0

    # 4D: Phase 3 Normal Mode Under-Budget (Frame 1, 50ms budget > render time)
    emu_4b.tmr1_period_insns = under_period
    emu_4b._tmr1_insn_accum = 0
    emu_4b.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_4b.reset_frame_counters()
    emu_4b.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    p3_under_bc = struct.unpack("<I", emu_4b.uc.mem_read(0x200000BC, 4))[0]
    p3_under_b8 = struct.unpack("<I", emu_4b.uc.mem_read(0x200000B8, 4))[0]
    assert p3_under_bc == 0
    assert 5 <= p3_under_b8 < 45, f"Expected elapsed render ms inside 5..44, got {p3_under_b8}"

    # 4E: 3-Frame Continuous Overrun Pacing Loop (Stock vs Phase 3 end-to-end ticks)
    pacing_period = max(40_000, min(p3_f0_insns // 50, p3_f1_insns // 55))
    stk_3f_ticks, stk_3f_insns = _measure_3frame_pacing_ticks(emu_4a, len(gif_bytes), pacing_period)
    p3_3f_ticks, p3_3f_insns = _measure_3frame_pacing_ticks(emu_4b, len(gif_bytes), pacing_period)
    pacing_speedup = round(stk_3f_ticks / p3_3f_ticks, 2)
    assert p3_3f_ticks < stk_3f_ticks, f"Expected Phase 3 fewer ticks ({p3_3f_ticks} >= {stk_3f_ticks})"

    results["test4_patch2_tmr1_pacing"] = {
        "passed": True,
        "overrun_period_insns": overrun_period,
        "under_period_insns": under_period,
        "pacing_period_insns": pacing_period,
        "stock_overrun_bc": stk_overrun_bc,
        "p3_overrun_bc": p3_overrun_bc,
        "p3_overrun_ticks": p3_overrun_ticks,
        "p3_primask_after": primask_after,
        "p3_splash_overrun_bc": splash_overrun_bc,
        "p3_under_budget_bc": p3_under_bc,
        "p3_under_budget_elapsed_ms": p3_under_b8,
        "stock_3f_elapsed_ticks": stk_3f_ticks,
        "p3_3f_elapsed_ticks": p3_3f_ticks,
        "stock_3f_insns": stk_3f_insns,
        "p3_3f_insns": p3_3f_insns,
        "pacing_fps_speedup_ratio": pacing_speedup,
    }
    print(
        f"[PASS] Test 4: Patch 2 TMR1 Pacing (Overrun BC: Stock={stk_overrun_bc} -> P3={p3_overrun_bc}, "
        f"Under-budget elapsed={p3_under_b8}ms/50ms, 3F ticks {stk_3f_ticks}ms->{p3_3f_ticks}ms [{pacing_speedup:.2f}x])"
    )

    # =========================================================================
    # TEST 5: Patch 1 SPIM 32 KB Stale Cache Invalidate
    # =========================================================================
    stale_off1_payload = struct.pack("<I", off1_len) + flash[0x0C0000 : 0x0C0000 + off1_len]
    real_pet_payload = struct.pack("<I", len(gif_bytes)) + gif_bytes
    emu_p1 = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_p1.boot_to_main_loop()
    assert _step_mainloop_hook(emu_p1) == 0x06E50
    cd_before = emu_p1.cdinval_count
    emu_p1.stage_stale_cache_overwrite(0x00E00000, real_pet_payload, stale_off1_payload)
    emu_p1.call_thumb(0x075A4, r0=0, r1=0x0B000000, r2=8)
    n_p1, mm_p1, sha_p1 = _render_frame0_and_check(emu_p1, 0x08E00004, len(gif_bytes), ref_565[0])
    assert emu_p1.cdinval_count == cd_before + 1
    assert n_p1 == 20 and mm_p1 == 0
    assert sha_p1 == golden["frames"][0]["fb_sha256"]

    results["test5_patch1_spim_cache_invalidate"] = {
        "passed": True,
        "cdinval_count": emu_p1.cdinval_count,
        "num_images": n_p1,
        "frame0_mismatches": mm_p1,
    }
    print("[PASS] Test 5: Patch 1 SPIM Stale Cache Invalidate (NumImages=20, mm=0)")

    # =========================================================================
    # TEST 6: SPI2 BUSY/TXFULL Freeze inside Patch 3A -> WDT Reset -> Safe Mode
    # =========================================================================
    emu_h = K360Emulator(
        patched_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        rststs_init=0x01,
        simulate_spi2_fifo=True,
    )
    emu_h.boot_to_main_loop()
    assert _step_mainloop_hook(emu_h) == 0x06E50
    assert emu_h.read_p3_telemetry()["perf_active"] == P3_PERF_MAGIC

    emu_h.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_h.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    wdm_va = int(meta["symbols"]["p3_lcd_write_data_multiple"], 16)
    wdm_triggered = [False]

    def _freeze_on_p3_wdm(uc, addr, sz, ud):
        if not wdm_triggered[0]:
            wdm_triggered[0] = True
            emu_h.freeze_spi2_busy = True
            emu_h.wdt_timeout_insns = 20_000
            emu_h.wdt_ticks_since_kick = 0

    h_wdm = emu_h.uc.hook_add(UC_HOOK_CODE, _freeze_on_p3_wdm, begin=wdm_va, end=wdm_va)
    sentinel = 0x20027F00
    emu_h.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu_h.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_h.uc.reg_write(UC_ARM_REG_R0, 0x08E00004)
    emu_h.uc.reg_write(UC_ARM_REG_R1, len(gif_bytes))
    emu_h.uc.reg_write(UC_ARM_REG_R2, 1)
    emu_h.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu_h.uc.emu_start(0x080E0 | 1, sentinel, timeout=0, count=5_000_000)
    emu_h.uc.hook_del(h_wdm)
    hang_pc = emu_h.uc.reg_read(UC_ARM_REG_PC)
    assert wdm_triggered[0] is True, "Did not reach p3_lcd_write_data_multiple!"
    assert emu_h.wdt_timed_out is True, "SPI2 freeze inside Patch 3A did not trigger WDT timeout!"
    cave_base = meta["cave_base"]
    cave_end = cave_base + meta["cave_size"]
    assert cave_base <= hang_pc < cave_end, f"Expected WDT hang inside P3 cave, got PC=0x{hang_pc:08X}"

    emu_h_saf = emu_h.clone_warm_reset(rststs=0x04)  # WDTRF
    emu_h_saf.boot_to_main_loop()
    mb_t6 = emu_h_saf.read_safety_mailbox()
    p3_t6 = emu_h_saf.read_p3_telemetry()
    assert mb_t6["checksum_ok"]
    assert mb_t6["safe_mode"] == 1
    assert mb_t6["last_fault_kind"] == 1
    assert p3_t6["perf_active"] == 0
    assert emu_h_saf.wdt_enabled is False

    assert _step_mainloop_hook(emu_h_saf) == 0x06E50
    assert emu_h_saf.read_p3_telemetry()["perf_active"] == 0
    n_t6, mm_t6, sha_t6 = _render_frame0_and_check(emu_h_saf, 0x08E00004, len(gif_bytes), ref_565[0])
    p3_t6_after = emu_h_saf.read_p3_telemetry()
    assert n_t6 == 20 and mm_t6 == 0 and sha_t6 == golden["frames"][0]["fb_sha256"]
    assert p3_t6_after["patch2_frames"] == 0
    assert p3_t6_after["patch3a_calls"] == 0
    assert emu_h_saf.spi2_rxfbclr_count == 0

    results["test6_spi2_freeze_inside_p3_wdt_safemode"] = {
        "passed": True,
        "hang_pc": f"0x{hang_pc:08X}",
        "wdt_timed_out": True,
        "safe_mode": mb_t6["safe_mode"],
        "last_fault_kind": mb_t6["last_fault_kind"],
        "perf_active_in_safemode": p3_t6_after["perf_active"],
        "patch2_frames_in_safemode": p3_t6_after["patch2_frames"],
        "patch3a_calls_in_safemode": p3_t6_after["patch3a_calls"],
        "wdt_enabled_in_safemode": emu_h_saf.wdt_enabled,
        "frame0_mismatches": mm_t6,
    }
    print(f"[PASS] Test 6: SPI2 Freeze in Patch 3A (PC=0x{hang_pc:05X}) -> WDT Reset -> Safe Mode")

    # =========================================================================
    # TEST 7: HardFault -> Clear perf_active -> SYSRESETREQ -> Safe Mode
    # =========================================================================
    emu_f = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_f.boot_to_main_loop()
    assert _step_mainloop_hook(emu_f) == 0x06E50
    assert emu_f.read_p3_telemetry()["perf_active"] == P3_PERF_MAGIC
    assert emu_f.inject_hardfault(fault_pc=0x0002D255, fault_lr=0x0000E0F9, cfsr=0x00008200, bfar=0xBAD00000)
    assert emu_f.read_p3_telemetry()["perf_active"] == 0
    assert emu_f.wdt_enabled is False

    emu_f_saf = emu_f.clone_warm_reset(rststs=0x20)
    emu_f_saf.boot_to_main_loop()
    mb_t7 = emu_f_saf.read_safety_mailbox()
    assert mb_t7["safe_mode"] == 1 and mb_t7["last_fault_kind"] == 2
    assert _step_mainloop_hook(emu_f_saf) == 0x06E50
    n_t7, mm_t7, _ = _render_frame0_and_check(emu_f_saf, 0x08E00004, len(gif_bytes), ref_565[0])
    p3_t7 = emu_f_saf.read_p3_telemetry()
    assert n_t7 == 20 and mm_t7 == 0 and p3_t7["perf_active"] == 0
    assert p3_t7["patch2_frames"] == 0 and p3_t7["patch3a_calls"] == 0

    results["test7_hardfault_safemode"] = {
        "passed": True,
        "safe_mode": mb_t7["safe_mode"],
        "last_fault_kind": mb_t7["last_fault_kind"],
        "fault_pc": f"0x{mb_t7['fault_pc']:08X}",
        "perf_active_in_safemode": p3_t7["perf_active"],
        "frame0_mismatches": mm_t7,
    }
    print("[PASS] Test 7: HardFault -> Clear P3 Gate -> SYSRESETREQ -> Safe Mode")

    # =========================================================================
    # TEST 8: 3x Consecutive Early Boot Fails -> Auto Safe Mode
    # =========================================================================
    emu_b = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01)
    for expected_fail in (1, 2, 3):
        emu_b.boot_to_main_loop()
        assert emu_b.read_safety_mailbox()["boot_fail_count"] == expected_fail
        assert emu_b.read_safety_mailbox()["safe_mode"] == 0
        emu_b = emu_b.clone_warm_reset(rststs=0x20)
    emu_b.boot_to_main_loop()
    mb_t8 = emu_b.read_safety_mailbox()
    assert mb_t8["checksum_ok"] and mb_t8["safe_mode"] == 1 and mb_t8["last_fault_kind"] == 3
    assert emu_b.wdt_enabled is False
    n_t8, mm_t8, _ = _render_frame0_and_check(emu_b, 0x08E00004, len(gif_bytes), ref_565[0])
    assert n_t8 == 20 and mm_t8 == 0 and emu_b.read_p3_telemetry()["perf_active"] == 0

    results["test8_bootloop_3x_safemode"] = {
        "passed": True,
        "safe_mode": mb_t8["safe_mode"],
        "last_fault_kind": mb_t8["last_fault_kind"],
        "boot_fail_count": mb_t8["boot_fail_count"],
        "frame0_mismatches": mm_t8,
    }
    print("[PASS] Test 8: 3x Early Boot Fails -> Auto Safe Mode")

    # =========================================================================
    # TEST 9: LDROM ISP Recovery (0x5A 0xA5 0xFA 0x00) Clears P3 Gate & Disarms WDT
    # =========================================================================
    def _verify_ldrom(emu_target, mode_name):
        pkt = b"\x5A\xA5\xFA\x00" + b"\x00" * 64
        emu_target.uc.mem_write(0x20000738, pkt)
        emu_target.uc.mem_write(0x20000335, b"\x00")
        emu_target.uc.mem_write(0x2000032C, b"\x01")
        emu_target.ldrom_boot_requested = False
        emu_target.wdt_enabled_at_ldrom_entry = None
        emu_target.uc.emu_start(0x06E4C | 1, 0x06E50, timeout=0, count=100_000)
        assert emu_target.ldrom_boot_requested is True, f"{mode_name}: LDROM not triggered"
        assert emu_target.wdt_enabled_at_ldrom_entry is False, f"{mode_name}: WDT armed at CPURST"
        assert emu_target.read_p3_telemetry()["perf_active"] == 0, f"{mode_name}: P3 gate not cleared"
        mb_isp = emu_target.read_safety_mailbox()
        assert mb_isp["checksum_ok"] and mb_isp["safe_mode"] == 0 and mb_isp["boot_fail_count"] == 0

    emu_n = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_n.boot_to_main_loop()
    assert _step_mainloop_hook(emu_n) == 0x06E50
    assert emu_n.read_p3_telemetry()["perf_active"] == P3_PERF_MAGIC
    _verify_ldrom(emu_n, "NormalMode")

    assert emu_h_saf.read_safety_mailbox()["safe_mode"] == 1
    _verify_ldrom(emu_h_saf, "SafeMode")

    results["test9_ldrom_isp_recovery"] = {
        "passed": True,
        "normal_mode_ldrom_requested": True,
        "normal_mode_wdt_enabled_at_ldrom_entry": False,
        "normal_mode_perf_cleared": True,
        "safe_mode_ldrom_requested": True,
        "safe_mode_wdt_enabled_at_ldrom_entry": False,
        "safe_mode_perf_cleared": True,
    }
    print("[PASS] Test 9: LDROM ISP Recovery (Normal + Safe Mode, P3 gate=0 & WDT=off)")

    elapsed = round(time.time() - t_start, 2)
    report = {
        "elapsed_sec": elapsed,
        "all_passed": True,
        "tests": results,
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nALL 9 PHASE 3 TESTS PASSED in {elapsed:.2f}s -> saved {REPORT_PATH}")


if __name__ == "__main__":
    run_all_tests()
