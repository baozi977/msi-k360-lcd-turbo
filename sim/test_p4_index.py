#!/usr/bin/env python3
"""Phase 4 Verification, O(1) GIF Scaling & Edge-Case Suite on Unicorn Cortex-M4 (5510 only)."""

import hashlib
import json
import struct
import time

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, arm_const as _uc_arm_const
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
)

from k360_emu import (
    DEFAULT_GIF_PATH,
    K360Emulator,
    STOCK_FLASH_PATH,
    STOCK_LCD_PATH,
    decode_gif_reference_rgb888,
    rgb888_to_rgb565,
)

PATCHED_BIN_PATH = "/root/k360-fw-patch/build/k360_p4_index.bin"
META_JSON_PATH = "/root/k360-fw-patch/build/k360_p4_meta.json"
GOLDEN_JSON_PATH = "/root/k360-fw-patch/golden/golden_pet_v3.json"
REPORT_PATH = "/root/k360-fw-patch/build/p4_test_report.json"

P3_PERF_MAGIC = 0xA55A0001
P4_CACHE_MAGIC = 0x50344958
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


def _lzw_encode_9bit(pixels):
    """Compliant GIF LZW encoder with min_code_size=8 and periodic clear codes so width stays 9 bits."""
    bits = 0
    nbits = 0
    out = bytearray()

    def write_code(code):
        nonlocal bits, nbits
        bits |= code << nbits
        nbits += 9
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8

    write_code(256)  # Clear code
    since_clear = 0
    for px in pixels:
        write_code(px & 0xFF)
        since_clear += 1
        if since_clear >= 240:
            write_code(256)
            since_clear = 0
    write_code(257)  # EOI
    if nbits > 0:
        out.append(bits & 0xFF)

    blocks = bytearray()
    for off in range(0, len(out), 255):
        chunk = out[off : off + 255]
        blocks.append(len(chunk))
        blocks.extend(chunk)
    blocks.append(0)
    return bytes(blocks)


def _make_synthetic_gif(width=240, height=320, gct_rgb=None, frames=None, pad_comment_bytes=0):
    """Build deterministic GIF89a binary with arbitrary GCE/LCT/disposal/frame counts."""
    if gct_rgb is None:
        gct_rgb = [
            (0, 0, 0),
            (255, 0, 0),
            (0, 255, 0),
            (0, 0, 255),
            (255, 255, 255),
            (255, 255, 0),
            (0, 255, 255),
            (255, 0, 255),
        ]
    gct_bits = max(0, (len(gct_rgb) - 1).bit_length() - 1)
    gct_count = 1 << (gct_bits + 1)
    padded_gct = list(gct_rgb) + [(0, 0, 0)] * (gct_count - len(gct_rgb))

    buf = bytearray()
    buf.extend(b"GIF89a")
    buf.extend(struct.pack("<HHBBB", width, height, 0x80 | gct_bits, 0, 0))
    for r, g, b in padded_gct:
        buf.extend(bytes((r, g, b)))

    # Netscape loop application extension (tests 0xFF skipping during indexing)
    buf.extend(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00")

    if pad_comment_bytes > 0:
        # Insert exact-sized GIF comment extension so caller hits exact byte length
        rem = pad_comment_bytes - 3  # 0x21 0xFE ... 0x00
        assert rem >= 2
        buf.extend(b"\x21\xFE")
        while rem > 0:
            if rem <= 256:
                chunk = rem - 1
            elif rem == 257:
                chunk = 253
            else:
                chunk = 255
            buf.append(chunk)
            buf.extend(b"P" * chunk)
            rem -= 1 + chunk
        buf.append(0)

    for fr in frames:
        x = fr.get("x", 0)
        y = fr.get("y", 0)
        w = fr.get("w", 10)
        h = fr.get("h", 10)
        disp = fr.get("disp", 1)
        delay = fr.get("delay", 5)
        trans_idx = fr.get("trans_idx", None)
        lct_rgb = fr.get("lct", None)
        color_idx = fr.get("color_idx", 1)

        if fr.get("gce", True):
            gce_packed = ((disp & 7) << 2) | (1 if trans_idx is not None else 0)
            buf.extend(struct.pack("<BBBBHB", 0x21, 0xF9, 4, gce_packed, delay, trans_idx or 0))
            buf.append(0)

        ip = 0
        lct_bytes = b""
        if lct_rgb is not None:
            lct_bits = max(0, (len(lct_rgb) - 1).bit_length() - 1)
            lct_count = 1 << (lct_bits + 1)
            ip = 0x80 | lct_bits
            tmp = bytearray()
            for r, g, b in list(lct_rgb) + [(0, 0, 0)] * (lct_count - len(lct_rgb)):
                tmp.extend(bytes((r, g, b)))
            lct_bytes = bytes(tmp)

        buf.extend(struct.pack("<BHHHHB", 0x2C, x, y, w, h, ip))
        buf.extend(lct_bytes)
        buf.append(8)  # LZW minimum code size
        buf.extend(_lzw_encode_9bit([color_idx] * (w * h)))

    buf.append(0x3B)
    return bytes(buf)


def _load_flash_blob(emu, offset, blob_bytes):
    emu.spiflash_backing[offset : offset + len(blob_bytes)] = blob_bytes
    emu.uc.mem_write(0x08000000 + offset, blob_bytes)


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
    assert emu.read_p3_telemetry()["perf_active"] == 0
    assert emu.read_p4_telemetry()["cache_magic"] == 0

    splash_fn = int(meta["symbols"]["safety_splash_show_gif"], 16)
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.reset_frame_counters()
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    splash_mm = sum(1 for a, b in zip(emu.fb, ref_565[0]) if a != b)
    p4_splash = emu.read_p4_telemetry()
    assert splash_mm == 0
    assert p4_splash["index_builds"] == 0
    assert p4_splash["fast_frames"] == 0
    assert p4_splash["fallback_frames"] == 1
    assert p4_splash["cache_magic"] == 0

    assert _step_mainloop_hook(emu) == 0x06E50
    mb_loop = emu.read_safety_mailbox()
    assert mb_loop["checksum_ok"] and mb_loop["boot_healthy"] == 1
    assert emu.read_p3_telemetry()["perf_active"] == P3_PERF_MAGIC

    results["test1_cold_boot_dual_gate"] = {
        "passed": True,
        "boot_insns": boot_info["boot_insns"],
        "splash_perf_active": 0,
        "splash_index_builds": p4_splash["index_builds"],
        "splash_fast_frames": p4_splash["fast_frames"],
        "splash_fallback_frames": p4_splash["fallback_frames"],
        "splash_cache_magic": p4_splash["cache_magic"],
        "splash_frame0_mismatches": splash_mm,
        "mainloop_perf_active": f"0x{P3_PERF_MAGIC:08X}",
    }
    print("[PASS] Test 1: Cold Boot + Splash Dual-Gate + Mainloop Activation")

    # =========================================================================
    # TEST 2: 20-Frame Pet v3 FIFO Golden Regression (0 GetImageInfo calls)
    # =========================================================================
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
    gii_calls_t2 = [0]
    emu2.uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: gii_calls_t2.__setitem__(0, gii_calls_t2[0] + 1), begin=0x03894, end=0x03894)

    emu2.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    total_insns_t2 = 0
    for fi in range(len(ref_565)):
        emu2.reset_frame_counters()
        if fi == 0:
            emu2.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
        emu2.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        emu2.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
        mm = sum(1 for a, b in zip(emu2.fb, ref_565[fi]) if a != b)
        fb_sha = hashlib.sha256(struct.pack("<76800H", *emu2.fb)).hexdigest()
        assert mm == 0, f"Test 2 Frame #{fi} mismatch={mm}"
        assert fb_sha == golden["frames"][fi]["fb_sha256"], f"Test 2 Frame #{fi} SHA mismatch"
        total_insns_t2 += emu2.insn_count
        cur_t = struct.unpack("<I", emu2.uc.mem_read(0x20000420, 4))[0]
        emu2.uc.mem_write(0x20000420, struct.pack("<I", (cur_t + 500) & 0xFFFFFFFF))
        assert _step_mainloop_hook(emu2) == 0x06E50
        assert not emu2.wdt_timed_out

    p4_t2 = emu2.read_p4_telemetry()
    assert gii_calls_t2[0] == 0
    assert p4_t2["index_builds"] == 1
    assert p4_t2["fast_frames"] == 20
    assert p4_t2["fallback_frames"] == 0
    assert p4_t2["cache_magic"] == P4_CACHE_MAGIC
    assert p4_t2["num_frames"] == 20

    results["test2_pet_v3_20frame_golden"] = {
        "passed": True,
        "frames": 20,
        "total_mismatch_pixels": 0,
        "get_image_info_calls": gii_calls_t2[0],
        "index_builds": p4_t2["index_builds"],
        "fast_frames": p4_t2["fast_frames"],
        "fallback_frames": p4_t2["fallback_frames"],
        "avg_insns_fifo": round(total_insns_t2 / 20, 1),
    }
    print(f"[PASS] Test 2: Pet v3 20F Golden (mm=0, builds=1, fast=20, gii=0, avg_insns={total_insns_t2/20:,.0f})")

    # =========================================================================
    # TEST 3: Long Built-in GIFs (Builtin[7] 60F 643KB & Builtin[2] 75F 288KB)
    # =========================================================================
    def _measure_spim_scaling(emu_target, gif_addr, gif_sz, target_frames):
        spim_lines = set()
        spim_bytes = [0]
        marks = {}
        gii_cnt = [0]

        def on_spim_rd(uc, access, addr, size, val, ud):
            spim_bytes[0] += size
            first_line = addr >> 5
            last_line = (addr + size - 1) >> 5
            for cl in range(first_line, last_line + 1):
                spim_lines.add(cl)

        def on_gii(uc, addr, sz, ud):
            gii_cnt[0] += 1

        def on_draw_start(uc, addr, sz, ud):
            marks["draw_start"] = emu_target.insn_count

        def on_dff_start(uc, addr, sz, ud):
            marks["dff_start"] = emu_target.insn_count

        h1 = emu_target.uc.hook_add(UC_HOOK_MEM_READ, on_spim_rd, begin=0x08000000, end=0x08FFFFFF)
        h2 = emu_target.uc.hook_add(UC_HOOK_CODE, on_gii, begin=0x03894, end=0x03894)
        h3 = emu_target.uc.hook_add(UC_HOOK_CODE, on_draw_start, begin=0x037D4, end=0x037D4)
        h4 = emu_target.uc.hook_add(UC_HOOK_CODE, on_dff_start, begin=0x0C0BC, end=0x0C0BC)

        emu_target.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
        emu_target.call_thumb(0x080E0, r0=gif_addr, r1=gif_sz, r2=1)

        out = {}
        for fi in target_frames:
            spim_lines.clear()
            spim_bytes[0] = 0
            marks.clear()
            emu_target.reset_frame_counters()
            emu_target.uc.mem_write(0x200000B4, struct.pack("<I", fi))
            emu_target.uc.mem_write(0x200000BC, struct.pack("<I", 1))
            emu_target.call_thumb(0x080E0, r0=gif_addr, r1=gif_sz, r2=1, max_insns=60_000_000)
            fb_sha = hashlib.sha256(struct.pack("<76800H", *emu_target.fb)).hexdigest()
            draw_skip = marks.get("dff_start", 0) - marks.get("draw_start", 0)
            total_pre_decode = marks.get("dff_start", 0)
            out[fi] = {
                "fb_sha256": fb_sha,
                "total_insns": emu_target.insn_count,
                "pre_decode_insns": total_pre_decode,
                "draw_skip_insns": draw_skip,
                "spim_cache_lines": len(spim_lines),
                "spim_bytes_read": spim_bytes[0],
            }

        emu_target.uc.hook_del(h1)
        emu_target.uc.hook_del(h2)
        emu_target.uc.hook_del(h3)
        emu_target.uc.hook_del(h4)
        return out, gii_cnt[0]

    emu_stk3 = K360Emulator(stock_fw, spiflash_bytes=flash)
    emu_stk3.boot_to_main_loop()
    emu_p4_3 = K360Emulator(patched_fw, spiflash_bytes=flash)
    emu_p4_3.boot_to_main_loop()
    assert _step_mainloop_hook(emu_p4_3) == 0x06E50

    b7_stk, b7_stk_gii = _measure_spim_scaling(emu_stk3, 0x081C0000, 643621, (0, 29, 59))
    b7_p4, b7_p4_gii = _measure_spim_scaling(emu_p4_3, 0x081C0000, 643621, (0, 29, 59))
    assert b7_p4_gii == 0 and b7_stk_gii == 3
    for fi in (0, 29, 59):
        assert b7_p4[fi]["fb_sha256"] == b7_stk[fi]["fb_sha256"], f"Builtin[7] F{fi} SHA mismatch"
    assert b7_p4[59]["spim_cache_lines"] < b7_stk[59]["spim_cache_lines"] // 5

    b2_stk, b2_stk_gii = _measure_spim_scaling(emu_stk3, 0x08130000, 288335, (0, 37, 74))
    b2_p4, b2_p4_gii = _measure_spim_scaling(emu_p4_3, 0x08130000, 288335, (0, 37, 74))
    assert b2_p4_gii == 0 and b2_stk_gii == 3
    for fi in (0, 37, 74):
        assert b2_p4[fi]["fb_sha256"] == b2_stk[fi]["fb_sha256"], f"Builtin[2] F{fi} SHA mismatch"
    assert b2_p4[74]["spim_cache_lines"] < b2_stk[74]["spim_cache_lines"] // 5

    results["test3_long_builtin_o1_scaling"] = {
        "passed": True,
        "builtin7_60f": {
            "stock_gii_calls": b7_stk_gii,
            "p4_gii_calls": b7_p4_gii,
            "f0_stock_lines": b7_stk[0]["spim_cache_lines"],
            "f0_p4_lines": b7_p4[0]["spim_cache_lines"],
            "f59_stock_lines": b7_stk[59]["spim_cache_lines"],
            "f59_p4_lines": b7_p4[59]["spim_cache_lines"],
            "f59_spim_line_reduction": round(b7_stk[59]["spim_cache_lines"] / b7_p4[59]["spim_cache_lines"], 2),
            "f59_stock_scan_insns": b7_stk[59]["pre_decode_insns"],
            "f59_p4_scan_insns": b7_p4[59]["pre_decode_insns"],
            "f59_scan_speedup": round(b7_stk[59]["pre_decode_insns"] / b7_p4[59]["pre_decode_insns"], 2),
        },
        "builtin2_75f": {
            "stock_gii_calls": b2_stk_gii,
            "p4_gii_calls": b2_p4_gii,
            "f74_stock_lines": b2_stk[74]["spim_cache_lines"],
            "f74_p4_lines": b2_p4[74]["spim_cache_lines"],
            "f74_spim_line_reduction": round(b2_stk[74]["spim_cache_lines"] / b2_p4[74]["spim_cache_lines"], 2),
            "f74_stock_scan_insns": b2_stk[74]["pre_decode_insns"],
            "f74_p4_scan_insns": b2_p4[74]["pre_decode_insns"],
            "f74_scan_speedup": round(b2_stk[74]["pre_decode_insns"] / b2_p4[74]["pre_decode_insns"], 2),
        },
    }
    print(
        f"[PASS] Test 3: O(1) Long GIFs (B7 F59 lines {b7_stk[59]['spim_cache_lines']}->{b7_p4[59]['spim_cache_lines']}, "
        f"scan {b7_stk[59]['pre_decode_insns']:,}->{b7_p4[59]['pre_decode_insns']:,}; "
        f"B2 F74 lines {b2_stk[74]['spim_cache_lines']}->{b2_p4[74]['spim_cache_lines']})"
    )

    # =========================================================================
    # TEST 4: Synthetic Edge Cases vs Stock Bit-Exactness
    # =========================================================================
    def _compare_stock_vs_p4_frames(gif_blob, indices, clear_fb=True):
        s_emu = K360Emulator(stock_fw, spiflash_bytes=flash)
        s_emu.boot_to_main_loop()
        p_emu = K360Emulator(patched_fw, spiflash_bytes=flash)
        p_emu.boot_to_main_loop()
        assert _step_mainloop_hook(p_emu) == 0x06E50

        _load_flash_blob(s_emu, 0x00E00000, struct.pack("<I", len(gif_blob)) + gif_blob)
        _load_flash_blob(p_emu, 0x00E00000, struct.pack("<I", len(gif_blob)) + gif_blob)

        if clear_fb:
            s_emu.fb = [0] * (240 * 320)
            p_emu.fb = [0] * (240 * 320)
        s_emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
        p_emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
        s_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)
        p_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)

        last_delay = None
        for fi in indices:
            s_emu.uc.mem_write(0x200000B4, struct.pack("<I", fi))
            s_emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
            s_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)

            p_emu.uc.mem_write(0x200000B4, struct.pack("<I", fi))
            p_emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
            p_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)

            s_sha = hashlib.sha256(struct.pack("<76800H", *s_emu.fb)).hexdigest()
            p_sha = hashlib.sha256(struct.pack("<76800H", *p_emu.fb)).hexdigest()
            assert p_sha == s_sha, f"Synthetic edge frame #{fi} SHA mismatch!"
            last_delay = struct.unpack("<I", p_emu.uc.mem_read(0x200006CC, 4))[0]
        return p_emu.read_p4_telemetry(), last_delay

    # 4A: Disposal == 2 shrinking sub-rect + Delay == 0 normalization
    disp2_gif = _make_synthetic_gif(
        frames=[
            {"x": 10, "y": 10, "w": 100, "h": 100, "color_idx": 1, "disp": 2, "delay": 0},
            {"x": 20, "y": 20, "w": 60, "h": 60, "color_idx": 2, "disp": 2, "delay": 5},
            {"x": 30, "y": 30, "w": 20, "h": 20, "color_idx": 3, "disp": 2, "delay": 4},
        ]
    )
    t4_disp2, delay_f0 = _compare_stock_vs_p4_frames(disp2_gif, (0, 1, 2))
    assert t4_disp2["fast_frames"] == 3 and t4_disp2["fallback_frames"] == 0
    # Re-check Frame 0 delay == 0 normalized to 10
    _, delay_zero_check = _compare_stock_vs_p4_frames(disp2_gif, (0,))
    assert delay_zero_check == 10, f"Expected delay=0 normalized to 10, got {delay_zero_check}"

    # 4B: Local Color Table (LCT) frames
    lct_gif = _make_synthetic_gif(
        frames=[
            {"x": 0, "y": 0, "w": 30, "h": 30, "color_idx": 1, "disp": 1, "delay": 4},
            {
                "x": 15,
                "y": 15,
                "w": 30,
                "h": 30,
                "color_idx": 2,
                "disp": 1,
                "delay": 4,
                "lct": [(0, 0, 0), (10, 20, 30), (120, 200, 40), (255, 128, 0)],
            },
        ]
    )
    t4_lct, _ = _compare_stock_vs_p4_frames(lct_gif, (0, 1))
    assert t4_lct["fast_frames"] == 2 and t4_lct["fallback_frames"] == 0

    # 4C: Over-limit 260-frame GIF (> 256 frames -> graceful fallback)
    frames_260 = [
        {"x": 0, "y": 0, "w": 10, "h": 10, "color_idx": (i % 6) + 1, "disp": 1, "delay": 4}
        for i in range(260)
    ]
    over260_gif = _make_synthetic_gif(frames=frames_260)
    t4_260, _ = _compare_stock_vs_p4_frames(over260_gif, (0, 259))
    assert t4_260["cache_magic"] == 0
    assert t4_260["fast_frames"] == 0 and t4_260["fallback_frames"] == 2

    # 4D: Truncated / malformed GIF graceful fallback
    bad_gif = disp2_gif[:30]
    p_bad = K360Emulator(patched_fw, spiflash_bytes=flash)
    p_bad.boot_to_main_loop()
    assert _step_mainloop_hook(p_bad) == 0x06E50
    _load_flash_blob(p_bad, 0x00E00000, struct.pack("<I", len(bad_gif)) + bad_gif)
    p_bad.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    p_bad.call_thumb(0x080E0, r0=0x08E00004, r1=len(bad_gif), r2=1)
    p_bad.uc.mem_write(0x200006B0 + 8, struct.pack("<I", 1))
    p_bad.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    p_bad.call_thumb(0x080E0, r0=0x08E00004, r1=len(bad_gif), r2=1)
    t4_bad = p_bad.read_p4_telemetry()
    assert t4_bad["cache_magic"] == 0 and t4_bad["fallback_frames"] == 1

    results["test4_synthetic_edge_cases_bit_exact"] = {
        "passed": True,
        "disposal2_fast_frames": t4_disp2["fast_frames"],
        "delay_zero_normalized_cs": delay_zero_check,
        "lct_fast_frames": t4_lct["fast_frames"],
        "over260_cache_magic": t4_260["cache_magic"],
        "over260_fallback_frames": t4_260["fallback_frames"],
        "malformed_fallback_frames": t4_bad["fallback_frames"],
    }
    print("[PASS] Test 4: Edge Cases (Disposal=2, LCT, Delay=0->10, >256F fallback, Malformed fallback)")

    # =========================================================================
    # TEST 5: Hot Overwrite Cache Invalidation (CDINVAL + Same-Size Fingerprint)
    # =========================================================================
    stale_off1_payload = struct.pack("<I", 131468) + flash[0x0C0000 : 0x0C0000 + 131468]
    real_pet_payload = struct.pack("<I", len(gif_bytes)) + gif_bytes
    emu_p1 = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_p1.boot_to_main_loop()
    assert _step_mainloop_hook(emu_p1) == 0x06E50

    cd_before = emu_p1.cdinval_count
    emu_p1.stage_stale_cache_overwrite(0x00E00000, real_pet_payload, stale_off1_payload)
    emu_p1.call_thumb(0x075A4, r0=0, r1=0x0B000000, r2=8)
    assert emu_p1.read_p4_telemetry()["cache_magic"] == 0
    n_p1, mm_p1, _ = _render_frame0_and_check(emu_p1, 0x08E00004, len(gif_bytes), ref_565[0])
    assert emu_p1.cdinval_count == cd_before + 1
    assert n_p1 == 20 and mm_p1 == 0
    builds_after_a = emu_p1.read_p4_telemetry()["index_builds"]
    assert builds_after_a == 1

    # 5B: Same-ptr AND exact same-size hot overwrite without CDINVAL -> caught by fingerprint!
    base_synth = _make_synthetic_gif(
        frames=[{"x": 0, "y": 0, "w": 64, "h": 64, "color_idx": 3, "disp": 1, "delay": 5}]
    )
    pad_needed = len(gif_bytes) - len(base_synth)
    assert pad_needed > 20
    same_size_synth = _make_synthetic_gif(
        frames=[{"x": 0, "y": 0, "w": 64, "h": 64, "color_idx": 3, "disp": 1, "delay": 5}],
        pad_comment_bytes=pad_needed,
    )
    assert len(same_size_synth) == len(gif_bytes)

    _load_flash_blob(emu_p1, 0x00E00004, same_size_synth)
    emu_p1.fb = [0] * (240 * 320)
    emu_p1.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_p1.call_thumb(0x080E0, r0=0x08E00004, r1=len(same_size_synth), r2=1)
    emu_p1.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_p1.call_thumb(0x080E0, r0=0x08E00004, r1=len(same_size_synth), r2=1)
    p4_sha_5b = hashlib.sha256(struct.pack("<76800H", *emu_p1.fb)).hexdigest()
    builds_after_b = emu_p1.read_p4_telemetry()["index_builds"]
    assert builds_after_b == builds_after_a + 1

    # Verify against Stock
    emu_stk5b = K360Emulator(stock_fw, spiflash_bytes=flash, custom_gif_bytes=same_size_synth)
    emu_stk5b.boot_to_main_loop()
    emu_stk5b.fb = [0] * (240 * 320)
    emu_stk5b.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_stk5b.call_thumb(0x080E0, r0=0x08E00004, r1=len(same_size_synth), r2=1)
    emu_stk5b.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_stk5b.call_thumb(0x080E0, r0=0x08E00004, r1=len(same_size_synth), r2=1)
    stk_sha_5b = hashlib.sha256(struct.pack("<76800H", *emu_stk5b.fb)).hexdigest()
    assert p4_sha_5b == stk_sha_5b

    results["test5_hot_overwrite_cache_invalidation"] = {
        "passed": True,
        "cdinval_count": emu_p1.cdinval_count,
        "pet_num_images": n_p1,
        "pet_mismatches": mm_p1,
        "builds_after_cdinval": builds_after_a,
        "builds_after_same_size_overwrite": builds_after_b,
        "same_size_sha_match": p4_sha_5b == stk_sha_5b,
    }
    print("[PASS] Test 5: Hot Overwrite Cache Invalidation (CDINVAL + Same-Size Fingerprint)")

    # =========================================================================
    # TEST 6: Patch 2 TMR1 Pacing Still Active Through p4_show_gif_step
    # =========================================================================
    emu_6 = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, simulate_spi2_fifo=True)
    emu_6.boot_to_main_loop()
    assert _step_mainloop_hook(emu_6) == 0x06E50
    emu_6.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_6.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu_6.uc.mem_write(0x200006CC, struct.pack("<I", 3))
    emu_6.uc.mem_write(0x200000B8, struct.pack("<I", 0))
    emu_6.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_6.reset_frame_counters()
    emu_6.tmr1_period_insns = 200_000
    emu_6._tmr1_insn_accum = 0
    emu_6.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    p4_overrun_bc = struct.unpack("<I", emu_6.uc.mem_read(0x200000BC, 4))[0]
    primask_6 = emu_6.uc.reg_read(_UC_PRIMASK_REG) if _UC_PRIMASK_REG is not None else 0
    assert emu_6.tmr1_ticks >= 30 and p4_overrun_bc == 1 and primask_6 == 0

    emu_6.tmr1_period_insns = 380_000
    emu_6._tmr1_insn_accum = 0
    emu_6.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_6.reset_frame_counters()
    emu_6.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    p4_under_bc = struct.unpack("<I", emu_6.uc.mem_read(0x200000BC, 4))[0]
    p4_under_b8 = struct.unpack("<I", emu_6.uc.mem_read(0x200000B8, 4))[0]
    assert p4_under_bc == 0 and 5 <= p4_under_b8 < 45

    results["test6_patch2_tmr1_pacing"] = {
        "passed": True,
        "overrun_bc": p4_overrun_bc,
        "primask_after": primask_6,
        "under_budget_bc": p4_under_bc,
        "under_budget_elapsed_ms": p4_under_b8,
    }
    print(f"[PASS] Test 6: Patch 2 TMR1 Pacing (Overrun BC={p4_overrun_bc}, Under={p4_under_b8}ms/50ms)")

    # =========================================================================
    # TEST 7: SPI2 Freeze inside Patch 3A -> WDT Reset -> Safe Mode Clears Cache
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
    emu_h.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_h.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    wdm_va = int(meta["symbols"]["p3_lcd_write_data_multiple"], 16)
    wdm_triggered = [False]

    def _freeze_on_wdm(uc, addr, sz, ud):
        if not wdm_triggered[0]:
            wdm_triggered[0] = True
            emu_h.freeze_spi2_busy = True
            emu_h.wdt_timeout_insns = 20_000
            emu_h.wdt_ticks_since_kick = 0

    h_wdm = emu_h.uc.hook_add(UC_HOOK_CODE, _freeze_on_wdm, begin=wdm_va, end=wdm_va)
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
    assert wdm_triggered[0] and emu_h.wdt_timed_out
    assert meta["cave_base"] <= hang_pc < meta["cave_base"] + meta["cave_size"]

    emu_h_saf = emu_h.clone_warm_reset(rststs=0x04)
    emu_h_saf.boot_to_main_loop()
    assert emu_h_saf.read_safety_mailbox()["safe_mode"] == 1
    assert emu_h_saf.read_p3_telemetry()["perf_active"] == 0
    assert emu_h_saf.read_p4_telemetry()["cache_magic"] == 0
    assert emu_h_saf.wdt_enabled is False
    assert _step_mainloop_hook(emu_h_saf) == 0x06E50
    n_t7, mm_t7, _ = _render_frame0_and_check(emu_h_saf, 0x08E00004, len(gif_bytes), ref_565[0])
    p4_t7 = emu_h_saf.read_p4_telemetry()
    assert n_t7 == 20 and mm_t7 == 0 and p4_t7["fast_frames"] == 0 and p4_t7["fallback_frames"] == 1

    results["test7_spi2_freeze_wdt_safemode"] = {
        "passed": True,
        "hang_pc": f"0x{hang_pc:08X}",
        "safe_mode": 1,
        "perf_active": 0,
        "cache_magic": p4_t7["cache_magic"],
        "fast_frames": p4_t7["fast_frames"],
        "fallback_frames": p4_t7["fallback_frames"],
        "frame0_mismatches": mm_t7,
    }
    print(f"[PASS] Test 7: SPI2 Freeze (PC=0x{hang_pc:05X}) -> WDT Reset -> Safe Mode")

    # =========================================================================
    # TEST 8: HardFault -> Clears P3 & P4 State -> SYSRESETREQ -> Safe Mode
    # =========================================================================
    emu_f = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_f.boot_to_main_loop()
    assert _step_mainloop_hook(emu_f) == 0x06E50
    _render_frame0_and_check(emu_f, 0x08E00004, len(gif_bytes), ref_565[0])
    assert emu_f.read_p4_telemetry()["cache_magic"] == P4_CACHE_MAGIC
    assert emu_f.inject_hardfault(fault_pc=0x0002D401, fault_lr=0x00008177, cfsr=0x00008200, bfar=0xBAD00000)
    assert emu_f.read_p3_telemetry()["perf_active"] == 0
    assert emu_f.read_p4_telemetry()["cache_magic"] == 0

    emu_f_saf = emu_f.clone_warm_reset(rststs=0x20)
    emu_f_saf.boot_to_main_loop()
    assert emu_f_saf.read_safety_mailbox()["safe_mode"] == 1
    n_t8, mm_t8, _ = _render_frame0_and_check(emu_f_saf, 0x08E00004, len(gif_bytes), ref_565[0])
    assert n_t8 == 20 and mm_t8 == 0 and emu_f_saf.read_p4_telemetry()["fallback_frames"] == 1

    results["test8_hardfault_safemode"] = {
        "passed": True,
        "safe_mode": 1,
        "perf_active": 0,
        "cache_magic": 0,
        "frame0_mismatches": mm_t8,
    }
    print("[PASS] Test 8: HardFault -> Cleared P3/P4 -> SYSRESETREQ -> Safe Mode")

    # =========================================================================
    # TEST 9: 3x Consecutive Early Boot Fails -> Auto Safe Mode
    # =========================================================================
    emu_b = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01)
    for exp in (1, 2, 3):
        emu_b.boot_to_main_loop()
        assert emu_b.read_safety_mailbox()["boot_fail_count"] == exp
        emu_b = emu_b.clone_warm_reset(rststs=0x20)
    emu_b.boot_to_main_loop()
    mb_t9 = emu_b.read_safety_mailbox()
    assert mb_t9["safe_mode"] == 1 and mb_t9["last_fault_kind"] == 3 and emu_b.wdt_enabled is False
    n_t9, mm_t9, _ = _render_frame0_and_check(emu_b, 0x08E00004, len(gif_bytes), ref_565[0])
    assert n_t9 == 20 and mm_t9 == 0

    results["test9_bootloop_3x_safemode"] = {
        "passed": True,
        "safe_mode": 1,
        "last_fault_kind": mb_t9["last_fault_kind"],
        "boot_fail_count": mb_t9["boot_fail_count"],
        "frame0_mismatches": mm_t9,
    }
    print("[PASS] Test 9: 3x Early Boot Fails -> Auto Safe Mode")

    # =========================================================================
    # TEST 10: LDROM ISP Recovery Clears P3/P4 & Disarms WDT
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
        assert emu_target.wdt_enabled_at_ldrom_entry is False, f"{mode_name}: WDT still enabled"
        assert emu_target.read_p3_telemetry()["perf_active"] == 0
        assert emu_target.read_p4_telemetry()["cache_magic"] == 0

    emu_n = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_n.boot_to_main_loop()
    assert _step_mainloop_hook(emu_n) == 0x06E50
    _render_frame0_and_check(emu_n, 0x08E00004, len(gif_bytes), ref_565[0])
    assert emu_n.read_p4_telemetry()["cache_magic"] == P4_CACHE_MAGIC
    _verify_ldrom(emu_n, "NormalMode")
    _verify_ldrom(emu_h_saf, "SafeMode")

    results["test10_ldrom_isp_recovery"] = {
        "passed": True,
        "normal_mode_ldrom_requested": True,
        "normal_mode_wdt_disarmed": True,
        "normal_mode_cache_cleared": True,
        "safe_mode_ldrom_requested": True,
        "safe_mode_wdt_disarmed": True,
        "safe_mode_cache_cleared": True,
    }
    print("[PASS] Test 10: LDROM ISP Recovery (Normal + Safe Mode, P3/P4 cleared & WDT=off)")

    elapsed = round(time.time() - t_start, 2)
    report = {
        "elapsed_sec": elapsed,
        "all_passed": True,
        "tests": results,
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nALL 10 PHASE 4 TESTS PASSED in {elapsed:.2f}s -> saved {REPORT_PATH}")


if __name__ == "__main__":
    run_all_tests()
