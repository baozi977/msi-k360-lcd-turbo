#!/usr/bin/env python3
"""Phase 8 Full Unicorn Verification Suite: TMR1 Double-IRQ Fix + K360S v1 Engine + Safety Core."""

from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
import struct
import sys
import time
import numpy as np
from PIL import Image
from unicorn import UC_HOOK_BLOCK

ROOT_DIR = "/root/k360-fw-patch"
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)
if os.path.join(ROOT_DIR, "tools") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))

from sim.k360_emu import (
    DEFAULT_GIF_PATH,
    K360Emulator,
    STOCK_FLASH_PATH,
    STOCK_LCD_PATH,
    decode_gif_reference_rgb888,
    rgb888_to_rgb565,
)
import k360s_codec as k360s

P8_BIN_PATH = "/root/k360-fw-patch/build/k360_p8_k360s_turbo.bin"
P8_META_PATH = "/root/k360-fw-patch/build/k360_p8_meta.json"
P8_REPORT_PATH = "/root/k360-fw-patch/build/p8_test_report.json"


def _load_bins():
    stock = open(STOCK_LCD_PATH, "rb").read()
    p8 = open(P8_BIN_PATH, "rb").read()
    flash = open(STOCK_FLASH_PATH, "rb").read()
    meta = json.load(open(P8_META_PATH, "r", encoding="utf-8"))
    return stock, p8, flash, meta


def _unlock_normal_mode(emu, meta=None):
    """Run safety_mainloop_hook once to unlock P3_PERF_ACTIVE."""
    if meta is None:
        meta = json.load(open(P8_META_PATH, "r", encoding="utf-8"))
    emu.uc.mem_write(0x2000032C, b"\x00")
    emu.call_thumb(int(meta["symbols"]["safety_mainloop_hook"], 16))
    p3 = emu.read_p3_telemetry()
    assert p3["perf_active"] == 0xA55A0001, f"Failed to unlock P3_PERF_ACTIVE: {p3}"


def _make_synthetic_frames(w=240, h=320):
    """4 frames: F0 full colorful pattern, F1 two dirty rects, F2 identical hold, F3 single dirty rect."""
    yy, xx = np.mgrid[0:h, 0:w]
    f0 = np.zeros((h, w, 3), dtype=np.uint8)
    f0[..., 0] = ((xx * 255) // max(1, w - 1)).astype(np.uint8)
    f0[..., 1] = ((yy * 255) // max(1, h - 1)).astype(np.uint8)
    f0[..., 2] = (((xx // 16 + yy // 16) % 2) * 200 + 30).astype(np.uint8)

    f1 = f0.copy()
    f1[20:68, 24:92] = [255, 64, 16]
    f1[160:212, 120:204] = [32, 224, 255]

    f2 = f1.copy()  # Hold frame (rect_count == 0)

    f3 = f1.copy()
    f3[80:140, 40:180, 0] = 240
    f3[80:140, 40:180, 1] = 220
    f3[80:140, 40:180, 2] = 40
    return [f0, f1, f2, f3]


def _make_area_delta_pair(w=240, h=320, frac=0.25):
    """Create 2-frame animation where Frame 1 modifies `frac` of screen area with realistic texture."""
    rng = np.random.default_rng(42)
    yy, xx = np.mgrid[0:h, 0:w]
    f0 = np.zeros((h, w, 3), dtype=np.uint8)
    f0[..., 0] = ((xx * 3) % 256).astype(np.uint8)
    f0[..., 1] = ((yy * 2) % 256).astype(np.uint8)
    f0[..., 2] = (((xx + yy) // 8) * 17 % 256).astype(np.uint8)

    f1 = f0.copy()
    dh = max(16, int(round(h * frac)))
    y0 = (h - dh) // 2
    patch = np.zeros((dh, w, 3), dtype=np.uint8)
    patch[..., 0] = ((np.arange(w)[None, :] // 4) * 9 % 256).astype(np.uint8)
    patch[..., 1] = ((np.arange(dh)[:, None] // 4) * 13 % 256).astype(np.uint8)
    patch[..., 2] = (rng.integers(0, 8, size=(dh, w)) * 32).astype(np.uint8)
    f1[y0 : y0 + dh, :] = patch
    return [f0, f1]


def test1_tmr1_double_irq_fix():
    stock, p8, flash, _ = _load_bins()

    def run_fw(fw_bytes):
        emu = K360Emulator(
            fw_bytes,
            spiflash_bytes=flash,
            simulate_tmr1_sync_delay=True,
            tmr1_sync_insns=40,
        )
        emu.boot_to_main_loop()
        emu.uc.mem_write(0x200006CC, struct.pack("<I", 4))  # delay_cs = 4 -> 40 ms
        emu.uc.mem_write(0x200000B8, struct.pack("<I", 0))  # GIF_TICK_MS = 0
        emu.uc.mem_write(0x200000BC, struct.pack("<I", 0))  # GIF_TIMER_EXPIRED = 0
        emu.uc.mem_write(0x20000420, struct.pack("<I", 1000))  # SYS_TICK_MS = 1000
        emu.tmr1_isr_entries = 0
        emu.tmr1_tail_chains = 0

        expired = 0
        for _ in range(500):
            emu.trigger_tmr1_irq()
            if struct.unpack("<I", emu.uc.mem_read(0x200000BC, 4))[0]:
                expired += 1
                emu.uc.mem_write(0x200000BC, struct.pack("<I", 0))

        sys_tick = struct.unpack("<I", emu.uc.mem_read(0x20000420, 4))[0]
        gif_rem = struct.unpack("<I", emu.uc.mem_read(0x200000B8, 4))[0]
        return emu, {
            "isr_entries": emu.tmr1_isr_entries,
            "tail_chains": emu.tmr1_tail_chains,
            "sys_tick_delta": sys_tick - 1000,
            "expired_count": expired,
            "gif_rem_ms": gif_rem,
        }

    _, stk_res = run_fw(stock)
    assert stk_res["isr_entries"] == 1000, f"Expected Stock 2x double-IRQ (1000), got {stk_res}"
    assert stk_res["tail_chains"] == 500, f"Expected Stock 500 tail-chains, got {stk_res}"
    assert stk_res["sys_tick_delta"] == 1000, f"Expected Stock +1000 ms, got {stk_res}"
    assert stk_res["expired_count"] == 25, f"Expected Stock 25 expirations in 500ms (2.00x), got {stk_res}"

    p8_emu, p8_res = run_fw(p8)
    assert p8_res["isr_entries"] == 500, f"Expected P8 exact 500 ISRs, got {p8_res}"
    assert p8_res["tail_chains"] == 0, f"Expected P8 0 tail-chains, got {p8_res}"
    assert p8_res["sys_tick_delta"] == 500, f"Expected P8 +500 ms, got {p8_res}"
    assert p8_res["expired_count"] == 12, f"Expected P8 12 expirations in 500ms (1.00x), got {p8_res}"
    assert p8_res["gif_rem_ms"] == 20, f"Expected P8 remainder 20 ms, got {p8_res}"
    t8 = p8_emu.read_p8_telemetry()
    assert t8["p8_tmr1_irqs"] == 500 and t8["p8_tmr1_spurious"] == 0, f"Bad P8 TMR1 telemetry: {t8}"

    # Verify spurious IRQ entry guard (TIF == 0 -> no counter increment)
    p8_emu.tmr1_tif = 0
    vec49 = struct.unpack_from("<I", p8, 0xC4)[0]
    p8_emu.call_thumb(vec49 & ~1)
    t8_after = p8_emu.read_p8_telemetry()
    sys_after = struct.unpack("<I", p8_emu.uc.mem_read(0x20000420, 4))[0]
    assert t8_after["p8_tmr1_spurious"] == 1, f"Expected spurious=1, got {t8_after}"
    assert sys_after == 1500, f"Spurious IRQ must not increment SYS_TICK_MS: {sys_after}"

    return {"passed": True, "stock": stk_res, "p8": p8_res, "p8_spurious_guarded": True}


def test2_k360s_all_codecs_bit_exact():
    _, p8, flash, _ = _load_bins()
    cases = [
        ("codec0_raw565_64mhz_portrait", 240, 320, k360s.CODEC_RAW_RGB565, True),
        ("codec1_pal8_64mhz_portrait", 240, 320, k360s.CODEC_PAL8, True),
        ("codec2_rle565_48mhz_portrait", 240, 320, k360s.CODEC_RLE_RGB565, False),
        ("codec3_rlepal8_64mhz_portrait", 240, 320, k360s.CODEC_RLE_PAL8, True),
        ("codec3_rlepal8_64mhz_landscape", 320, 240, k360s.CODEC_RLE_PAL8, True),
    ]
    results = {}

    for name, w, h, codec_id, use_64mhz in cases:
        frames = _make_synthetic_frames(w, h)
        delays = [40, 40, 40, 40]
        blob, stats = k360s.encode_k360s(
            frames,
            delays,
            delta=True,
            tol=0,
            use_64mhz=use_64mhz,
            force_codec=codec_id,
        )
        hdr, ref_fbs, descs = k360s.decode_k360s_reference(blob)
        assert descs[2]["rect_count"] == 0, f"Expected hold frame at index 2: {descs[2]}"

        emu = K360Emulator(
            p8,
            spiflash_bytes=flash,
            simulate_spi2_fifo=True,
            dynamic_spi2_clock=True,
        )
        emu.boot_to_main_loop()
        _unlock_normal_mode(emu)
        emu.load_gif_at(0x00400000, blob)

        if w > h:
            emu.madctl = 0x20
            gui_ctx = struct.unpack("<I", emu.uc.mem_read(0x20000490, 4))[0]
            emu.uc.mem_write(gui_ctx + 8, struct.pack("<4h", 0, 0, w - 1, h - 1))

        emu.reset_frame_counters()
        now_ms = 5000
        for fi in range(len(ref_fbs)):
            emu.uc.mem_write(0x20000420, struct.pack("<I", now_ms))
            emu.call_thumb(0x083C8, r0=1, r1=0)
            mm = sum(1 for a, b in zip(emu.fb, ref_fbs[fi]) if a != b)
            assert mm == 0, f"{name} frame #{fi} pixel mismatch={mm}!"
            assert emu.cs_pin == 1, f"{name} frame #{fi} CS not high!"
            assert ((emu.spi2_ctl >> 8) & 0x1F) == 8, f"{name} frame #{fi} DWIDTH != 8!"
            assert (emu.spi2_clkdiv & 0x1FF) == 3 or fi == 2, f"{name} frame #{fi} CLKDIV != 3!"
            now_ms += delays[fi]

        expected_hz = 64_000_000 if use_64mhz else 48_000_000
        assert emu.spi2_max_hz_seen == expected_hz, (
            f"{name}: expected max_hz={expected_hz}, got {emu.spi2_max_hz_seen}"
        )
        t8 = emu.read_p8_telemetry()
        assert t8["p8_k360s_frames"] == 4, f"{name}: bad k360s_frames {t8}"
        results[name] = {
            "bytes": len(blob),
            "max_hz": emu.spi2_max_hz_seen,
            "rects_drawn": t8["p8_k360s_rects"],
            "mismatches": 0,
        }

    return {"passed": True, "cases": results}


def test3_k360s_60fps_benchmark_and_pacing():
    _, p8, flash, _ = _load_bins()

    def bench_case(frames, force_codec, delta):
        blob, stats = k360s.encode_k360s(
            frames,
            [17] * len(frames),
            delta=delta,
            tol=0,
            use_64mhz=True,
            force_codec=force_codec,
        )
        emu = K360Emulator(
            p8,
            spiflash_bytes=flash,
            simulate_spi2_fifo=True,
            dynamic_spi2_clock=True,
            include_suspitv=True,
        )
        emu.boot_to_main_loop()
        _unlock_normal_mode(emu)
        emu.load_gif_at(0x00400000, blob)

        # Draw Frame 0 (full)
        emu.uc.mem_write(0x20000420, struct.pack("<I", 1000))
        emu.reset_frame_counters()
        emu.call_thumb(0x083C8, r0=1, r1=0)
        f0_insns = emu.insn_count
        f0_ms = round(f0_insns / 192_000.0, 2)

        # Draw Frame 1 (measured delta / full)
        emu.uc.mem_write(0x20000420, struct.pack("<I", 1017))
        emu.reset_frame_counters()
        emu.call_thumb(0x083C8, r0=1, r1=0)
        f1_insns = emu.insn_count
        f1_ms = round(f1_insns / 192_000.0, 2)
        return {
            "blob_bytes": len(blob),
            "f0_ms": f0_ms,
            "f0_fps_max": round(1000.0 / max(0.01, f0_ms), 1),
            "f1_ms": f1_ms,
            "f1_fps_max": round(1000.0 / max(0.01, f1_ms), 1),
            "f1_spi2_bytes": emu.spi2_tx_bytes,
            "f1_ramwr_pixels": emu.ramwr_pixels,
        }

    pair_full = _make_area_delta_pair(240, 320, frac=1.0)
    pair_50 = _make_area_delta_pair(240, 320, frac=0.50)
    pair_25 = _make_area_delta_pair(240, 320, frac=0.25)

    b_raw_full = bench_case(pair_full, k360s.CODEC_RAW_RGB565, delta=False)
    b_rle_full = bench_case(pair_full, k360s.CODEC_RLE_PAL8, delta=False)
    b_delta_50 = bench_case(pair_50, k360s.CODEC_RLE_PAL8, delta=True)
    b_delta_25 = bench_case(pair_25, k360s.CODEC_RLE_PAL8, delta=True)

    assert b_delta_50["f1_ms"] < 12.0, f"50% dirty-rect too slow: {b_delta_50}"
    assert b_delta_25["f1_ms"] < 7.0, f"25% dirty-rect too slow: {b_delta_25}"

    # Drift-free 1 ms pacing test: 60 fps cadence [16, 17, 17, 16, 17, 17] -> sum 100 ms
    tiny_frames = [np.full((240, 320, 3), i * 30, dtype=np.uint8) for i in range(6)]
    # Use hold frames (rect_count=0) for ultra-fast pacing check on 60 fps + 25 fps
    delays_60 = [16, 17, 17, 16, 17, 17]
    blob_60, _ = k360s.encode_k360s(
        [tiny_frames[0]] * 6, delays_60, delta=True, tol=0, use_64mhz=True, force_codec=k360s.CODEC_RLE_PAL8
    )
    emu = K360Emulator(p8, spiflash_bytes=flash)
    emu.boot_to_main_loop()
    _unlock_normal_mode(emu)
    emu.load_gif_at(0x00400000, blob_60)

    draw_times = []
    prev_cnt = 0
    for t in range(105):
        emu.uc.mem_write(0x20000420, struct.pack("<I", 2000 + t))
        emu.call_thumb(0x083C8, r0=1, r1=0)
        cur_cnt = emu.read_p8_telemetry()["p8_k360s_frames"]
        if cur_cnt > prev_cnt:
            draw_times.append(t)
            prev_cnt = cur_cnt

    expected_60 = [0, 16, 33, 50, 66, 83, 100]
    assert draw_times == expected_60, f"60fps pacing mismatch: got {draw_times}, expected {expected_60}"

    # 25 fps cadence [40]*10 -> exact 400 ms
    blob_25, _ = k360s.encode_k360s(
        [tiny_frames[0]] * 10, [40] * 10, delta=True, tol=0, use_64mhz=True, force_codec=k360s.CODEC_RLE_PAL8
    )
    emu.load_gif_at(0x00400000, blob_25)
    draw_times_25 = []
    prev_cnt = emu.read_p8_telemetry()["p8_k360s_frames"]
    for t in range(405):
        emu.uc.mem_write(0x20000420, struct.pack("<I", 5000 + t))
        emu.call_thumb(0x083C8, r0=1, r1=0)
        cur_cnt = emu.read_p8_telemetry()["p8_k360s_frames"]
        if cur_cnt > prev_cnt:
            draw_times_25.append(t)
            prev_cnt = cur_cnt

    expected_25 = [0, 40, 80, 120, 160, 200, 240, 280, 320, 360, 400]
    assert draw_times_25 == expected_25, f"25fps pacing mismatch: got {draw_times_25}, expected {expected_25}"

    return {
        "passed": True,
        "raw565_full_100pct": b_raw_full,
        "rlepal8_full_100pct": b_rle_full,
        "rlepal8_delta_50pct": b_delta_50,
        "rlepal8_delta_25pct": b_delta_25,
        "pacing_60fps_ms": draw_times,
        "pacing_25fps_ms": draw_times_25,
    }


def test4_k360s_corrupt_bounds_safety():
    _, p8, flash, _ = _load_bins()
    emu = K360Emulator(p8, spiflash_bytes=flash, simulate_spi2_fifo=True, dynamic_spi2_clock=True)
    emu.boot_to_main_loop()
    _unlock_normal_mode(emu)

    bad_payloads = [
        b"K360" + b"\x00" * 20,  # truncated < 32B
        struct.pack("<4sHHHHHHIIII", b"K360", 1, 2, 240, 320, 1, 0, 9999, 0, 0, 0),  # ftab OOB
        struct.pack("<4sHHHHHHIIII", b"K360", 1, 2, 240, 320, 1, 0, 32, 0, 0, 0)
        + struct.pack("<IIHBBI", 48, 8, 40, 0, 1, 0)
        + struct.pack("<HHHH", 0, 0, 240, 320),  # truncated RAW rect payload
        struct.pack("<4sHHHHHHIIII", b"K360", 1, 2, 240, 320, 1, 0, 32, 0, 0, 0)
        + struct.pack("<IIHBBI", 48, 16, 40, 0, 1, 0)
        + struct.pack("<HHHH", 200, 0, 100, 10) + b"\x00" * 8,  # rect x+w > 240 OOB
        struct.pack("<4sHHHHHHIIII", b"K360", 1, 2, 240, 320, 1, 0, 32, 0, 0, 0)
        + struct.pack("<IIHBBI", 48, 8, 40, 99, 1, 0)
        + b"\x00" * 8,  # invalid codec 99
        struct.pack("<4sHHHHHHIIII", b"K360", 1, 2, 240, 320, 1, 0, 32, 0, 0, 0)
        + struct.pack("<IIHBBI", 48, 22, 40, 2, 1, 0)
        + struct.pack("<HHHHI", 0, 0, 16, 16, 10)
        + bytes([128 + 10, 0xFF, 0x00, 5, 1, 2, 3, 4, 5, 6]),  # truncated RLE16 stream
    ]

    for idx, bad in enumerate(bad_payloads):
        emu.load_gif_at(0x00400000, bad)
        emu.uc.mem_write(0x20000420, struct.pack("<I", 1000 + idx * 100))
        emu.call_thumb(0x083C8, r0=1, r1=0)
        assert emu.cs_pin == 1, f"Corrupt #{idx} left CS=0!"
        assert ((emu.spi2_ctl >> 8) & 0x1F) == 8, f"Corrupt #{idx} left DWIDTH!=8!"
        assert not emu.pdma_active_ch0 and emu.spi2_pdmactl == 0, f"Corrupt #{idx} left PDMA active!"

    # Now load a valid K360S and verify clean recovery
    frames = _make_synthetic_frames(240, 320)[:1]
    good, _ = k360s.encode_k360s(frames, [40], delta=False, use_64mhz=True, force_codec=k360s.CODEC_RLE_PAL8)
    _, ref_fbs, _ = k360s.decode_k360s_reference(good)
    emu.load_gif_at(0x00400000, good)
    emu.uc.mem_write(0x20000420, struct.pack("<I", 9000))
    emu.call_thumb(0x083C8, r0=1, r1=0)
    mm = sum(1 for a, b in zip(emu.fb, ref_fbs[0]) if a != b)
    assert mm == 0, f"Post-corrupt recovery mismatch={mm}"
    return {"passed": True, "corrupt_cases_survived": len(bad_payloads)}


def test5_gif_regression_and_10mb():
    _, p8, flash, _ = _load_bins()
    gif_bytes = open(DEFAULT_GIF_PATH, "rb").read()
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)

    emu = K360Emulator(p8, spiflash_bytes=flash, simulate_spi2_fifo=True, dynamic_spi2_clock=True)
    emu.boot_to_main_loop()
    _unlock_normal_mode(emu)
    emu.load_gif_at(0x00400000, gif_bytes)  # 10 MB slot!
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")

    for fi in range(len(ref_frames)):
        if fi == 0:
            emu.call_thumb(0x083C8, r0=1, r1=0)
        emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        emu.call_thumb(0x083C8, r0=1, r1=0)
        ref_565 = [rgb888_to_rgb565(*px) for px in ref_frames[fi]]
        mm = sum(1 for a, b in zip(emu.fb, ref_565) if a != b)
        assert mm == 0, f"GIF 10MB slot frame #{fi} mismatch={mm}"

    # Verify legacy 0x08E00004 fallback when 0x08400000 is erased
    emu.uc.mem_write(0x08400000, b"\xFF" * 16)
    emu.load_custom_gif(gif_bytes)
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.call_thumb(0x083C8, r0=1, r1=0)
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(0x083C8, r0=1, r1=0)
    ref0 = [rgb888_to_rgb565(*px) for px in ref_frames[0]]
    assert sum(1 for a, b in zip(emu.fb, ref0) if a != b) == 0

    # Verify 10 MB upload erase remap (0x08E00000 -> 0x08400000) for 3 MB file
    emu.enable_spim_flash_write_stub()
    emu.erased_blocks.clear()
    emu.uc.mem_write(0x2000033C, struct.pack("<I", 0x08E00000))
    emu.uc.mem_write(0x20000364, struct.pack("<I", 3 * 1024 * 1024))
    meta = json.load(open(P8_META_PATH, "r", encoding="utf-8"))
    rc = emu.call_thumb(int(meta["symbols"]["p5_upload_erase_blocks"], 16))
    assert rc == 1, f"p5_upload_erase_blocks returned {rc}"
    new_base = struct.unpack("<I", emu.uc.mem_read(0x2000033C, 4))[0]
    assert new_base == 0x08400000, f"Expected remapped base 0x08400000, got 0x{new_base:08X}"
    assert len(emu.erased_blocks) == 49, f"Expected 49 blocks for 3MB+4B, got {len(emu.erased_blocks)}"
    return {"passed": True, "pet_frames": len(ref_frames), "erased_blocks_3mb": len(emu.erased_blocks)}


def test6_k360s_pdma_stall_wdt_safemode():
    _, p8, flash, _ = _load_bins()
    frames = _make_synthetic_frames(240, 320)[:1]
    blob, _ = k360s.encode_k360s(frames, [40], delta=False, use_64mhz=True, force_codec=k360s.CODEC_RAW_RGB565)

    emu = K360Emulator(
        p8,
        spiflash_bytes=flash,
        simulate_spi2_fifo=True,
        dynamic_spi2_clock=True,
    )
    emu.boot_to_main_loop()
    _unlock_normal_mode(emu)
    emu.load_gif_at(0x00400000, blob)
    emu.freeze_pdma = True
    emu.wdt_timeout_insns = 400_000
    emu.wdt_ticks_since_kick = 0
    emu.wdt_timed_out = False

    sentinel = 0x20027F00
    emu.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu.uc.reg_write(0x18 if False else 0, 1)  # unused
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR
    emu.uc.reg_write(UC_ARM_REG_R0, 1)
    emu.uc.reg_write(UC_ARM_REG_R1, 0)
    emu.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu.uc.emu_start(0x083C8 | 1, sentinel, timeout=0, count=2_000_000)
    assert emu.wdt_timed_out, "Expected WDT timeout during frozen PDMA mid-K360S!"

    emu2 = emu.clone_warm_reset(rststs=0x04)  # WDTRF
    emu2.freeze_pdma = False
    emu2.wdt_timeout_insns = None
    emu2.boot_to_main_loop()
    mb = emu2.read_safety_mailbox()
    assert mb["safe_mode"] == 1 and mb["last_fault_kind"] == 1, f"Expected WDT Safe Mode, got {mb}"
    emu2.uc.mem_write(0x2000032C, b"\x00")
    meta = json.load(open(P8_META_PATH, "r", encoding="utf-8"))
    emu2.call_thumb(int(meta["symbols"]["safety_mainloop_hook"], 16))
    assert emu2.read_p3_telemetry()["perf_active"] == 0, "Safe Mode must keep P3_PERF_ACTIVE=0!"

    # Calling Show_Profile(1) with K360S in 0x08400004 must bypass K360S cleanly in Safe Mode!
    emu2.call_thumb(0x083C8, r0=1, r1=0)
    t8 = emu2.read_p8_telemetry()
    assert t8["p8_k360s_frames"] == 0, f"K360S must not execute in Safe Mode: {t8}"
    assert ((emu2.clksel2 >> 10) & 3) == 2 and (emu2.spi2_clkdiv & 0x1FF) == 1, "SPI2 must remain Stock 48MHz PCLK1!"
    return {"passed": True, "safe_mode": mb["safe_mode"], "fault_kind": mb["last_fault_kind"]}


def test7_spi2_freeze_wdt_safemode():
    _, p8, flash, _ = _load_bins()
    emu = K360Emulator(p8, spiflash_bytes=flash, simulate_spi2_fifo=True)
    emu.boot_to_main_loop()
    _unlock_normal_mode(emu)
    emu.freeze_spi2_busy = True
    emu.wdt_timeout_insns = 300_000
    emu.wdt_ticks_since_kick = 0
    emu.wdt_timed_out = False

    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR
    sentinel = 0x20027F00
    emu.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu.uc.mem_write(0x2001E200, b"\xAA" * 16)
    meta = json.load(open(P8_META_PATH, "r", encoding="utf-8"))
    wdm = int(meta["symbols"]["p3_lcd_write_data_multiple"], 16)
    emu.uc.reg_write(UC_ARM_REG_R0, 0x2001E200)
    emu.uc.reg_write(UC_ARM_REG_R1, 16)
    emu.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu.uc.emu_start(wdm | 1, sentinel, timeout=0, count=2_000_000)
    assert emu.wdt_timed_out, "Expected WDT timeout during frozen SPI2!"

    emu2 = emu.clone_warm_reset(rststs=0x04)
    emu2.freeze_spi2_busy = False
    emu2.wdt_timeout_insns = None
    emu2.boot_to_main_loop()
    mb = emu2.read_safety_mailbox()
    assert mb["safe_mode"] == 1 and mb["last_fault_kind"] == 1, f"Expected Safe Mode, got {mb}"
    return {"passed": True, "safe_mode": mb["safe_mode"]}


def test8_hardfault_mid_k360s_64mhz_burst():
    _, p8, flash, meta = _load_bins()
    frames = _make_synthetic_frames(240, 320)[:1]
    blob, _ = k360s.encode_k360s(frames, [40], delta=False, use_64mhz=True, force_codec=k360s.CODEC_RAW_RGB565)

    emu = K360Emulator(p8, spiflash_bytes=flash, simulate_spi2_fifo=True, dynamic_spi2_clock=True)
    emu.boot_to_main_loop()
    _unlock_normal_mode(emu)
    emu.load_gif_at(0x00400000, blob)

    draw_sym = int(meta["symbols"]["p8_k360s_draw_frame"], 16)
    trapped = {"hit": False}

    def on_block(uc, address, size, user_data):
        if not trapped["hit"] and emu.pdma_xfers >= 4 and (emu.spi2_clkdiv & 0x1FF) == 2 and ((emu.spi2_ctl >> 8) & 0x1F) == 16:
            trapped["hit"] = True
            uc.emu_stop()

    hh = emu.uc.hook_add(UC_HOOK_BLOCK, on_block, begin=draw_sym, end=draw_sym + 0x1000)
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR
    sentinel = 0x20027F00
    emu.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu.uc.reg_write(UC_ARM_REG_R0, 1)
    emu.uc.reg_write(UC_ARM_REG_R1, 0)
    emu.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu.uc.emu_start(0x083C8 | 1, sentinel, timeout=0, count=20_000_000)
    emu.uc.hook_del(hh)
    assert trapped["hit"], "Failed to trap mid-64MHz-K360S burst!"

    reset_ok = emu.inject_hardfault(fault_pc=draw_sym | 1, fault_lr=0x00008475)
    assert reset_ok, "HardFault handler did not issue SYSRESETREQ!"
    assert not emu.pdma_active_ch0 and emu.spi2_pdmactl == 0, "HardFault left PDMA active!"
    assert ((emu.clksel2 >> 10) & 3) == 2, f"HardFault did not restore PCLK1: clksel2=0x{emu.clksel2:08X}"
    assert (emu.spi2_clkdiv & 0x1FF) == 1, f"HardFault did not restore CLKDIV=1: {emu.spi2_clkdiv}"
    assert ((emu.spi2_ctl >> 8) & 0x1F) == 8, f"HardFault did not restore DWIDTH=8: ctl=0x{emu.spi2_ctl:08X}"
    assert emu.cs_pin == 1, "HardFault did not raise CS!"
    assert emu.read_k360s_state()["magic"] == 0, "HardFault did not clear K360sState.magic!"
    mb = emu.read_safety_mailbox()
    assert mb["last_fault_kind"] == 2 and mb["safe_mode"] == 1, f"Bad HardFault mailbox: {mb}"

    emu2 = emu.clone_warm_reset(rststs=0x20)
    emu2.boot_to_main_loop()
    assert emu2.read_safety_mailbox()["safe_mode"] == 1
    return {"passed": True, "pdma_xfers_at_trap": emu.pdma_xfers, "restored_hz": emu._spi2_current_hz()}


def test9_bootloop_and_ldrom_isp_recovery():
    _, p8, flash, _ = _load_bins()

    # Part A: 3x bootloop -> 4th boot enters FAULT_BOOT_LIMIT Safe Mode
    emu = K360Emulator(p8, spiflash_bytes=flash)
    for _ in range(3):
        emu.boot_to_main_loop()  # never calls safety_mainloop_hook -> boot_healthy stays 0
        emu = emu.clone_warm_reset(rststs=0x20)
    emu.boot_to_main_loop()
    mb_bl = emu.read_safety_mailbox()
    assert mb_bl["safe_mode"] == 1 and mb_bl["last_fault_kind"] == 3, f"Expected FAULT_BOOT_LIMIT, got {mb_bl}"

    # Part B: From live 64 MHz K360S Normal Mode -> 0xFA 0x00 LDROM ISP cleanly disarms everything
    frames = _make_synthetic_frames(240, 320)[:1]
    blob, _ = k360s.encode_k360s(frames, [40], delta=False, use_64mhz=True, force_codec=k360s.CODEC_RLE_PAL8)
    emu_isp = K360Emulator(p8, spiflash_bytes=flash, simulate_spi2_fifo=True, dynamic_spi2_clock=True)
    emu_isp.boot_to_main_loop()
    _unlock_normal_mode(emu_isp)
    emu_isp.load_gif_at(0x00400000, blob)
    emu_isp.call_thumb(0x083C8, r0=1, r1=0)
    assert emu_isp.read_k360s_state()["magic"] == 0x4B333653
    assert ((emu_isp.clksel2 >> 10) & 3) == 1  # PLL active

    # Stage UART ISP packet [0x78, 0x00, 0xFA, 0x00] in slot 0
    emu_isp.uc.mem_write(0x20000335, b"\x00")
    emu_isp.uc.mem_write(0x2000032C, b"\x01")
    emu_isp.uc.mem_write(0x20000738, bytes([0x78, 0x00, 0xFA, 0x00]) + b"\x00" * 64)

    from unicorn.arm_const import UC_ARM_REG_LR
    meta = json.load(open(P8_META_PATH, "r", encoding="utf-8"))
    ml_hook = int(meta["symbols"]["safety_mainloop_hook"], 16)
    sentinel = 0x20027F00
    emu_isp.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu_isp.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu_isp.uc.emu_start(ml_hook | 1, sentinel, timeout=0, count=2_000_000)

    assert emu_isp.ldrom_boot_requested, "LDROM ISP boot not requested!"
    assert emu_isp.wdt_enabled_at_ldrom_entry is False, "WDT was still enabled at LDROM entry!"
    assert not emu_isp.pdma_active_ch0 and emu_isp.spi2_pdmactl == 0, "PDMA not disarmed before LDROM!"
    assert ((emu_isp.clksel2 >> 10) & 3) == 2 and (emu_isp.spi2_clkdiv & 0x1FF) == 1, "SPI2 not restored to Stock before LDROM!"
    assert emu_isp.read_k360s_state()["magic"] == 0, "K360sState.magic not cleared before LDROM!"
    return {"passed": True, "bootloop_fault_kind": mb_bl["last_fault_kind"], "ldrom_ok": True}


TESTS = [
    ("test1_tmr1_double_irq_fix", test1_tmr1_double_irq_fix),
    ("test2_k360s_all_codecs_bit_exact", test2_k360s_all_codecs_bit_exact),
    ("test3_k360s_60fps_benchmark_and_pacing", test3_k360s_60fps_benchmark_and_pacing),
    ("test4_k360s_corrupt_bounds_safety", test4_k360s_corrupt_bounds_safety),
    ("test5_gif_regression_and_10mb", test5_gif_regression_and_10mb),
    ("test6_k360s_pdma_stall_wdt_safemode", test6_k360s_pdma_stall_wdt_safemode),
    ("test7_spi2_freeze_wdt_safemode", test7_spi2_freeze_wdt_safemode),
    ("test8_hardfault_mid_k360s_64mhz_burst", test8_hardfault_mid_k360s_64mhz_burst),
    ("test9_bootloop_and_ldrom_isp_recovery", test9_bootloop_and_ldrom_isp_recovery),
]


def _run_named(idx):
    name, fn = TESTS[idx]
    t0 = time.time()
    res = fn()
    return name, round(time.time() - t0, 2), res


def main():
    t_all = time.time()
    report = {"workers": 4, "all_passed": False, "tests": {}}
    with ProcessPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(_run_named, i) for i in range(len(TESTS))]
        for fut in futs:
            name, dt, res = fut.result()
            res["elapsed_sec"] = dt
            report["tests"][name] = res
            print(f"[PASS] {name} ({dt:.2f}s): {json.dumps(res, ensure_ascii=False)[:180]}")

    report["elapsed_sec"] = round(time.time() - t_all, 2)
    report["all_passed"] = all(v.get("passed") for v in report["tests"].values())
    with open(P8_REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nALL {len(TESTS)}/{len(TESTS)} PHASE 8 TESTS PASSED in {report['elapsed_sec']:.2f}s -> {P8_REPORT_PATH}")


if __name__ == "__main__":
    main()
