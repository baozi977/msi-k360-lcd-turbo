#!/usr/bin/env python3
"""Phase 5 Multi-Process Unicorn Suite: Patch 5 Row Batching + 10 MB Flash + Safety Core (5510 only)."""

import concurrent.futures
import hashlib
import json
import multiprocessing
import os
import struct
import time

from unicorn import UC_HOOK_CODE, arm_const as _uc_arm_const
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

PATCHED_BIN_PATH = "/root/k360-fw-patch/build/k360_p5_final.bin"
META_JSON_PATH = "/root/k360-fw-patch/build/k360_p5_meta.json"
GOLDEN_JSON_PATH = "/root/k360-fw-patch/golden/golden_pet_v3.json"
ANIME_GIF_PATH = "/tmp/anime_k360_final.gif"
REPORT_PATH = "/root/k360-fw-patch/build/p5_test_report.json"

P3_PERF_MAGIC = 0xA55A0001
P4_CACHE_MAGIC = 0x50344958
P4_INDEX_ADDR = 0x2001B000
_UC_PRIMASK_REG = getattr(_uc_arm_const, "UC_ARM_REG_PRIMASK", None)


def _step_mainloop_hook(emu, max_insns=100_000):
    emu.uc.emu_start(0x06E4C | 1, 0x06E50, timeout=0, count=max_insns)
    return emu.uc.reg_read(UC_ARM_REG_PC)


def _load_flash_blob(emu, offset, blob_bytes):
    emu.spiflash_backing[offset : offset + len(blob_bytes)] = blob_bytes
    emu.uc.mem_write(0x08000000 + offset, blob_bytes)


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

    write_code(256)
    since_clear = 0
    for px in pixels:
        write_code(px & 0xFF)
        since_clear += 1
        if since_clear >= 240:
            write_code(256)
            since_clear = 0
    write_code(257)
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
    buf.extend(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00")

    if pad_comment_bytes > 0:
        rem = pad_comment_bytes - 3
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
        interlace = 1 if fr.get("interlace", False) else 0
        pixels = fr.get("pixels", None)
        if pixels is None:
            pixels = [fr.get("color_idx", 1)] * (w * h)

        if fr.get("gce", True):
            gce_packed = ((disp & 7) << 2) | (1 if trans_idx is not None else 0)
            buf.extend(struct.pack("<BBBBHB", 0x21, 0xF9, 4, gce_packed, delay, trans_idx or 0))
            buf.append(0)

        ip = 0x40 if interlace else 0
        lct_bytes = b""
        if lct_rgb is not None:
            lct_bits = max(0, (len(lct_rgb) - 1).bit_length() - 1)
            lct_count = 1 << (lct_bits + 1)
            ip |= 0x80 | lct_bits
            tmp = bytearray()
            for r, g, b in list(lct_rgb) + [(0, 0, 0)] * (lct_count - len(lct_rgb)):
                tmp.extend(bytes((r, g, b)))
            lct_bytes = bytes(tmp)

        buf.extend(struct.pack("<BHHHHB", 0x2C, x, y, w, h, ip))
        buf.extend(lct_bytes)
        buf.append(8)
        buf.extend(_lzw_encode_9bit(pixels))

    buf.append(0x3B)
    return bytes(buf)


def _load_common():
    stock_fw = open(STOCK_LCD_PATH, "rb").read()
    patched_fw = open(PATCHED_BIN_PATH, "rb").read()
    meta = json.load(open(META_JSON_PATH, "r", encoding="utf-8"))
    flash = open(STOCK_FLASH_PATH, "rb").read()
    gif_bytes = open(DEFAULT_GIF_PATH, "rb").read()
    golden = json.load(open(GOLDEN_JSON_PATH, "r", encoding="utf-8"))
    return stock_fw, patched_fw, meta, flash, gif_bytes, golden


def _group_a_boot_and_pet():
    stock_fw, patched_fw, meta, flash, gif_bytes, golden = _load_common()
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)
    ref_565 = [[rgb888_to_rgb565(*px) for px in f] for f in ref_frames]
    out = {}

    # TEST 1: Cold Boot + Splash Dual-Gate + Mainloop Activation
    emu = K360Emulator(
        patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01, simulate_spi2_fifo=True
    )
    boot_info = emu.boot_to_main_loop()
    assert emu.read_p3_telemetry()["perf_active"] == 0
    assert emu.read_p4_telemetry(P4_INDEX_ADDR)["cache_magic"] == 0

    splash_fn = int(meta["symbols"]["safety_splash_show_gif"], 16)
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.reset_frame_counters()
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    splash_mm = sum(1 for a, b in zip(emu.fb, ref_565[0]) if a != b)
    p5_splash = emu.read_p5_telemetry()
    assert splash_mm == 0
    assert p5_splash["p5_fast_frames"] == 0 and p5_splash["p5_fallback_frames"] == 1
    assert emu.read_p4_telemetry(P4_INDEX_ADDR)["fallback_frames"] == 1

    assert _step_mainloop_hook(emu) == 0x06E50
    assert emu.read_p3_telemetry()["perf_active"] == P3_PERF_MAGIC
    out["test1_cold_boot_dual_gate"] = {
        "passed": True,
        "boot_insns": boot_info["boot_insns"],
        "splash_mm": splash_mm,
        "splash_p5_fast": p5_splash["p5_fast_frames"],
        "splash_p5_fallback": p5_splash["p5_fallback_frames"],
    }

    # TEST 2: Pet v3 20-Frame FIFO Golden Regression + SetWindow Comparison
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
    emu2.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    tot_insns = 0
    tot_win = 0
    tot_spi2 = 0
    for fi in range(len(ref_565)):
        emu2.reset_frame_counters()
        if fi == 0:
            emu2.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
        emu2.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        emu2.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
        mm = sum(1 for a, b in zip(emu2.fb, ref_565[fi]) if a != b)
        fb_sha = hashlib.sha256(struct.pack("<76800H", *emu2.fb)).hexdigest()
        assert mm == 0, f"Pet v3 F{fi} mm={mm}"
        assert fb_sha == golden["frames"][fi]["fb_sha256"], f"Pet v3 F{fi} SHA mismatch"
        tot_insns += emu2.insn_count
        tot_win += emu2.set_window_calls
        tot_spi2 += emu2.spi2_tx_bytes
        cur_t = struct.unpack("<I", emu2.uc.mem_read(0x20000420, 4))[0]
        emu2.uc.mem_write(0x20000420, struct.pack("<I", (cur_t + 500) & 0xFFFFFFFF))
        assert _step_mainloop_hook(emu2) == 0x06E50
        assert not emu2.wdt_timed_out

    p4_2 = emu2.read_p4_telemetry(P4_INDEX_ADDR)
    p5_2 = emu2.read_p5_telemetry()
    assert p4_2["index_builds"] == 1 and p4_2["fast_frames"] == 20 and p4_2["fallback_frames"] == 0
    assert p5_2["p5_fast_frames"] == 20 and p5_2["p5_fallback_frames"] == 0
    out["test2_pet_v3_20frame_golden"] = {
        "passed": True,
        "frames": 20,
        "mismatches": 0,
        "p5_fast_frames": p5_2["p5_fast_frames"],
        "p5_spans_flushed": p5_2["p5_spans_flushed"],
        "avg_insns": round(tot_insns / 20, 1),
        "avg_est_ms_192mhz": round(tot_insns / 20 / 192000.0, 2),
        "avg_set_window": round(tot_win / 20, 1),
        "avg_spi2_bytes": round(tot_spi2 / 20, 1),
    }
    return out


def _group_b_anime_f0_f36(task):
    stock_fw, patched_fw, _, flash, _, _ = _load_common()
    mode, fi = task
    anime_bytes = open(ANIME_GIF_PATH, "rb").read()
    emu = K360Emulator(
        patched_fw if mode == "p5" else stock_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=anime_bytes,
        rststs_init=0x01 if mode == "p5" else 0x00,
        wdt_timeout_insns=120_000_000,
        simulate_spi2_fifo=True,
    )
    emu.boot_to_main_loop()
    if mode == "p5":
        assert _step_mainloop_hook(emu) == 0x06E50
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(anime_bytes), r2=1)
    emu.reset_frame_counters()
    emu.uc.mem_write(0x200000B4, struct.pack("<I", fi))
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(anime_bytes), r2=1, max_insns=120_000_000)
    assert not emu.wdt_timed_out and len(emu.fault_events) == 0
    fb_sha = hashlib.sha256(struct.pack("<76800H", *emu.fb)).hexdigest()
    res = {
        "mode": mode,
        "frame": fi,
        "insns": emu.insn_count,
        "est_ms_192mhz": round(emu.insn_count / 192000.0, 2),
        "set_window": emu.set_window_calls,
        "spi2_bytes": emu.spi2_tx_bytes,
        "ramwr_pixels": emu.ramwr_pixels,
        "fb_sha": fb_sha,
    }
    if mode == "p5":
        res["p4"] = emu.read_p4_telemetry(P4_INDEX_ADDR)
        res["p5"] = emu.read_p5_telemetry()
    return res


def _group_c_synthetic_edge_cases():
    stock_fw, patched_fw, _, flash, _, _ = _load_common()

    def _run_pair(gif_blob, indices, x0=0, y0=0, rot_dir=None, bg_clear=True):
        s_emu = K360Emulator(stock_fw, spiflash_bytes=flash)
        s_emu.boot_to_main_loop()
        p_emu = K360Emulator(patched_fw, spiflash_bytes=flash)
        p_emu.boot_to_main_loop()
        assert _step_mainloop_hook(p_emu) == 0x06E50

        if rot_dir is not None:
            s_emu.call_thumb(0x00DF9, r0=rot_dir)
            p_emu.call_thumb(0x00DF9, r0=rot_dir)
        if bg_clear:
            s_emu.fb = [0x1234] * 76800
            p_emu.fb = [0x1234] * 76800

        _load_flash_blob(s_emu, 0x00E00000, struct.pack("<I", len(gif_blob)) + gif_blob)
        _load_flash_blob(p_emu, 0x00E00000, struct.pack("<I", len(gif_blob)) + gif_blob)

        s_emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
        p_emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
        s_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)
        p_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)
        for fi in indices:
            s_emu.uc.mem_write(0x200000B4, struct.pack("<I", fi))
            s_emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
            s_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)

            p_emu.uc.mem_write(0x200000B4, struct.pack("<I", fi))
            p_emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
            p_emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_blob), r2=1)

            s_sha = hashlib.sha256(struct.pack("<76800H", *s_emu.fb)).hexdigest()
            p_sha = hashlib.sha256(struct.pack("<76800H", *p_emu.fb)).hexdigest()
            assert p_sha == s_sha, f"Mismatch on frame #{fi}!"
        return p_emu

    def _call_draw_sub_pos(emu, gif_addr, gif_len, x0, y0, fi):
        from unicorn.arm_const import UC_ARM_REG_R3, UC_ARM_REG_SP
        sp0 = emu.uc.reg_read(UC_ARM_REG_SP)
        sp_call = sp0 - 8
        emu.uc.mem_write(sp_call, struct.pack("<II", fi, 0))
        emu.uc.reg_write(UC_ARM_REG_SP, sp_call)
        emu.uc.reg_write(UC_ARM_REG_R3, y0 & 0xFFFFFFFF)
        r = emu.call_thumb(0x037B4, r0=gif_addr, r1=gif_len, r2=x0 & 0xFFFFFFFF, r3=y0 & 0xFFFFFFFF)
        emu.uc.reg_write(UC_ARM_REG_SP, sp0)
        return r

    # 4A: Mid-row transparent holes (3 non-trans spans per row) + Disposal=2
    holes_px = []
    for y in range(40):
        for x in range(120):
            if (10 <= x < 25) or (50 <= x < 65) or (90 <= x < 105):
                holes_px.append(0)  # transparent
            else:
                holes_px.append(1 + ((x + y) % 5))
    holes_gif = _make_synthetic_gif(
        frames=[
            {"x": 0, "y": 0, "w": 240, "h": 320, "color_idx": 4, "disp": 1, "delay": 5},
            {"x": 20, "y": 20, "w": 120, "h": 40, "pixels": holes_px, "trans_idx": 0, "disp": 2, "delay": 5},
            {"x": 30, "y": 25, "w": 50, "h": 20, "color_idx": 2, "disp": 2, "delay": 5},
        ]
    )
    p_4a = _run_pair(holes_gif, (0, 1, 2))
    assert p_4a.read_p5_telemetry()["p5_fast_frames"] == 3 and p_4a.read_p5_telemetry()["p5_fallback_frames"] == 0

    # 4B: Interlaced GIF (Flags & 0x40) with LCT + distinct per-row colors
    inter_px = []
    for y in range(64):
        c = 1 + (y % 6)
        inter_px.extend([c if (x % 9) else 0 for x in range(48)])
    inter_gif = _make_synthetic_gif(
        frames=[
            {"x": 10, "y": 10, "w": 48, "h": 64, "pixels": inter_px, "trans_idx": 0, "interlace": True,
             "lct": [(0, 0, 0), (255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 0), (255, 0, 255), (0, 255, 255), (255, 255, 255)]}
        ]
    )
    p_4b = _run_pair(inter_gif, (0,))
    assert p_4b.read_p5_telemetry()["p5_fast_frames"] == 1

    # 4C: ClipRect 4-edge clipping via GUI_GIF_DrawSub at (-15, -20) and (210, 290)
    clip_px = [1 + ((x + y * 3) % 6) for y in range(64) for x in range(48)]
    clip_gif = _make_synthetic_gif(
        frames=[{"x": 0, "y": 0, "w": 48, "h": 64, "pixels": clip_px, "trans_idx": None, "disp": 1}]
    )
    s_clip = K360Emulator(stock_fw, spiflash_bytes=flash)
    s_clip.boot_to_main_loop()
    p_clip = K360Emulator(patched_fw, spiflash_bytes=flash)
    p_clip.boot_to_main_loop()
    assert _step_mainloop_hook(p_clip) == 0x06E50
    _load_flash_blob(s_clip, 0x00E00000, struct.pack("<I", len(clip_gif)) + clip_gif)
    _load_flash_blob(p_clip, 0x00E00000, struct.pack("<I", len(clip_gif)) + clip_gif)
    for pos in ((-15, -20), (210, 290)):
        _call_draw_sub_pos(s_clip, 0x08E00004, len(clip_gif), pos[0], pos[1], 0)
        _call_draw_sub_pos(p_clip, 0x08E00004, len(clip_gif), pos[0], pos[1], 0)
        assert hashlib.sha256(struct.pack("<76800H", *p_clip.fb)).hexdigest() == hashlib.sha256(struct.pack("<76800H", *s_clip.fb)).hexdigest()
    assert p_clip.read_p5_telemetry()["p5_fast_frames"] == 2

    # 4D: Landscape 320x240 row width check (SetDirection(1))
    land_px = []
    for y in range(240):
        for x in range(320):
            if x == 0 or x == 319 or y == 0 or y == 239:
                land_px.append(4)
            else:
                land_px.append(1 + ((x // 16 + y // 16) % 5))
    land_gif = _make_synthetic_gif(
        width=320, height=240,
        frames=[{"x": 0, "y": 0, "w": 320, "h": 240, "pixels": land_px, "disp": 1}]
    )
    s_land = K360Emulator(stock_fw, spiflash_bytes=flash)
    s_land.boot_to_main_loop()
    p_land = K360Emulator(patched_fw, spiflash_bytes=flash)
    p_land.boot_to_main_loop()
    assert _step_mainloop_hook(p_land) == 0x06E50
    s_land.uc.mem_write(0x200000AA, b"\x01")
    p_land.uc.mem_write(0x200000AA, b"\x01")
    s_land.call_thumb(0x00DF9, r0=1)
    p_land.call_thumb(0x00DF9, r0=1)
    assert (p_land.madctl & 0x20) != 0, f"SetDirection(1) MADCTL=0x{p_land.madctl:02X}"
    _load_flash_blob(s_land, 0x00E00000, struct.pack("<I", len(land_gif)) + land_gif)
    _load_flash_blob(p_land, 0x00E00000, struct.pack("<I", len(land_gif)) + land_gif)
    s_land.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    p_land.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    s_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    p_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    s_land.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    p_land.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    s_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    p_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    assert hashlib.sha256(struct.pack("<76800H", *p_land.fb)).hexdigest() == hashlib.sha256(struct.pack("<76800H", *s_land.fb)).hexdigest()
    assert p_land.read_p5_telemetry()["p5_fast_frames"] == 1

    # 4E: 300-frame GIF (1,024-frame P4IndexCache fast path) & 1,050-frame GIF (>1024 fallback, P5 still fast)
    f300 = [{"x": 0, "y": 0, "w": 16, "h": 16, "color_idx": (i % 6) + 1, "disp": 1, "delay": 4} for i in range(300)]
    gif_300 = _make_synthetic_gif(frames=f300)
    p_300 = _run_pair(gif_300, (0, 299))
    p4_300 = p_300.read_p4_telemetry(P4_INDEX_ADDR)
    assert p4_300["cache_magic"] == P4_CACHE_MAGIC and p4_300["num_frames"] == 300
    assert p4_300["fast_frames"] == 2 and p4_300["fallback_frames"] == 0
    assert p_300.read_p5_telemetry()["p5_fast_frames"] == 2

    f1050 = [{"x": 0, "y": 0, "w": 12, "h": 12, "color_idx": (i % 6) + 1, "disp": 1, "delay": 4} for i in range(1050)]
    gif_1050 = _make_synthetic_gif(frames=f1050)
    p_1050 = _run_pair(gif_1050, (0, 1049))
    p4_1050 = p_1050.read_p4_telemetry(P4_INDEX_ADDR)
    assert p4_1050["cache_magic"] == 0 and p4_1050["fallback_frames"] == 2
    assert p_1050.read_p5_telemetry()["p5_fast_frames"] == 2

    return {
        "passed": True,
        "holes_disp2_fast": p_4a.read_p5_telemetry()["p5_fast_frames"],
        "interlace_lct_fast": p_4b.read_p5_telemetry()["p5_fast_frames"],
        "cliprect_fast": p_clip.read_p5_telemetry()["p5_fast_frames"],
        "landscape_320x240_fast": p_land.read_p5_telemetry()["p5_fast_frames"],
        "f300_p4_num_frames": p4_300["num_frames"],
        "f1050_p4_fallback": p4_1050["fallback_frames"],
        "f1050_p5_fast": p_1050.read_p5_telemetry()["p5_fast_frames"],
    }


def _group_d_10mb_and_safety():
    stock_fw, patched_fw, meta, flash, gif_bytes, golden = _load_common()
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)
    ref_565 = [[rgb888_to_rgb565(*px) for px in f] for f in ref_frames]
    out = {}

    # TEST 5: 10 MB Custom Slot + Legacy 0x08E00004 Fallback + CMD 0xC0/0x00F3C Erase Bounds & WDT
    # 5A: Legacy fallback when 0x08400000 is erased
    emu_leg = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_leg.boot_to_main_loop()
    assert _step_mainloop_hook(emu_leg) == 0x06E50
    _load_flash_blob(emu_leg, 0x00400000, b"\xFF" * 32)
    emu_leg.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_leg.call_thumb(0x083C9, r0=1, r1=0)
    emu_leg.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_leg.call_thumb(0x083C9, r0=1, r1=0)
    assert sum(1 for a, b in zip(emu_leg.fb, ref_565[0]) if a != b) == 0
    assert emu_leg.read_p4_telemetry(P4_INDEX_ADDR)["gif_ptr"] == 0x08E00004

    # 5B: >1 MB (2.2 MB) GIF at 0x08400000 played via ShowProfile(1, 0) + Stock parity
    big_base = _make_synthetic_gif(
        frames=[{"x": 0, "y": 0, "w": 240, "h": 320, "color_idx": 5, "disp": 1, "delay": 5}]
    )
    target_big_sz = 2_200_000
    big_gif = _make_synthetic_gif(
        frames=[{"x": 0, "y": 0, "w": 240, "h": 320, "color_idx": 5, "disp": 1, "delay": 5}],
        pad_comment_bytes=target_big_sz - len(big_base),
    )
    assert len(big_gif) == target_big_sz
    emu_big = K360Emulator(patched_fw, spiflash_bytes=flash)
    emu_big.boot_to_main_loop()
    assert _step_mainloop_hook(emu_big) == 0x06E50
    _load_flash_blob(emu_big, 0x00400000, struct.pack("<I", len(big_gif)) + big_gif)
    emu_big.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_big.call_thumb(0x083C9, r0=1, r1=0)
    emu_big.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_big.call_thumb(0x083C9, r0=1, r1=0)
    p4_big = emu_big.read_p4_telemetry(P4_INDEX_ADDR)
    p5_big = emu_big.read_p5_telemetry()
    assert p4_big["gif_ptr"] == 0x08400004 and p4_big["gif_size"] == target_big_sz
    assert p4_big["fast_frames"] == 1 and p5_big["p5_fast_frames"] == 1

    emu_stk_big = K360Emulator(stock_fw, spiflash_bytes=flash)
    emu_stk_big.boot_to_main_loop()
    _load_flash_blob(emu_stk_big, 0x00400000, struct.pack("<I", len(big_gif)) + big_gif)
    emu_stk_big.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_stk_big.call_thumb(0x080E0, r0=0x08400004, r1=len(big_gif), r2=1, max_insns=60_000_000)
    emu_stk_big.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_stk_big.call_thumb(0x080E0, r0=0x08400004, r1=len(big_gif), r2=1, max_insns=60_000_000)
    assert hashlib.sha256(struct.pack("<76800H", *emu_big.fb)).hexdigest() == hashlib.sha256(struct.pack("<76800H", *emu_stk_big.fb)).hexdigest()

    # 5C: CMD 0xC0 (frozen) + 0x00F3C Erase Loop (Off-by-1 fix, 4 MB WDT kick, 11 MB oversize reject)
    def _inject_c0_and_run(emu_t, sz_val):
        emu_t.erased_blocks.clear()
        emu_t.flash_writes.clear()
        pkt = struct.pack("<BBBBIB", 0x5A, 0xA5, 0xC0, 0x05, sz_val, 0x00) + b"\x00" * 58
        emu_t.uc.mem_write(0x20000738, pkt)
        emu_t.uc.mem_write(0x20000335, b"\x00")
        emu_t.uc.mem_write(0x2000032C, b"\x01")
        assert _step_mainloop_hook(emu_t) == 0x06E50
        assert struct.unpack("<I", emu_t.uc.mem_read(0x2000033C, 4))[0] == 0x08E00000
        assert struct.unpack("<I", emu_t.uc.mem_read(0x20000364, 4))[0] == sz_val
        assert emu_t.uc.mem_read(0x2000036D, 1)[0] == 0
        emu_t.call_thumb(0x00F3D, r0=0, max_insns=10_000_000)

    emu_er = K360Emulator(patched_fw, spiflash_bytes=flash, rststs_init=0x01)
    emu_er.boot_to_main_loop()
    assert _step_mainloop_hook(emu_er) == 0x06E50
    emu_er.enable_spim_flash_write_stub()
    emu_er.wdt_timeout_insns = 30_000
    emu_er.wdt_ticks_since_kick = 0

    # Off-by-1 boundary: 0x0001FFFE (+4 header = 0x00020002 -> MUST erase 3 blocks!)
    _inject_c0_and_run(emu_er, 0x0001FFFE)
    assert [a for a, _ in emu_er.erased_blocks] == [0x08400000, 0x08410000, 0x08420000], emu_er.erased_blocks
    assert struct.unpack("<I", emu_er.uc.mem_read(0x2000033C, 4))[0] == 0x08400000
    assert emu_er.flash_writes[0] == (0x08400000, struct.pack("<I", 0x0001FFFE))
    assert emu_er.uc.mem_read(0x2000036D, 1)[0] == 1

    # 4 MB erase (65 blocks) with tight WDT=30,000 insns (>65 kicks proves per-block WDT feed!)
    kicks_before = emu_er.wdt_reset_count
    p5_eb_before = emu_er.read_p5_telemetry()["p5_erase_blocks"]
    _inject_c0_and_run(emu_er, 4 * 1024 * 1024)
    assert not emu_er.wdt_timed_out
    assert len(emu_er.erased_blocks) == 65
    assert emu_er.erased_blocks[-1][0] == 0x08400000 + 64 * 0x10000
    assert emu_er.wdt_reset_count - kicks_before >= 65
    assert emu_er.read_p5_telemetry()["p5_erase_blocks"] - p5_eb_before == 65

    # 11 MB oversize reject -> 0 blocks erased, g_upload_state=0xFF, active=0
    _inject_c0_and_run(emu_er, 11 * 1024 * 1024)
    assert len(emu_er.erased_blocks) == 0 and len(emu_er.flash_writes) == 0
    assert emu_er.uc.mem_read(0x2000036D, 1)[0] == 0xFF
    assert emu_er.uc.mem_read(0x20000370, 1)[0] == 0

    out["test5_10mb_slot_and_erase_safety"] = {
        "passed": True,
        "legacy_fallback_ptr": "0x08E00004",
        "big_2_2mb_ptr": "0x08400004",
        "boundary_0x1fffe_blocks": 3,
        "erase_4mb_blocks": 65,
        "erase_4mb_wdt_kicks": emu_er.wdt_reset_count - kicks_before,
        "oversize_11mb_rejected": True,
    }

    # TEST 6: SPI2 Freeze inside Patch 3A (called by Patch 5) -> WDT -> Safe Mode
    emu_h = K360Emulator(
        patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01, simulate_spi2_fifo=True
    )
    emu_h.boot_to_main_loop()
    assert _step_mainloop_hook(emu_h) == 0x06E50
    emu_h.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_h.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    wdm_va = int(meta["symbols"]["p3_lcd_write_data_multiple"], 16)
    trig = [False]

    def _freeze_on_wdm(uc, addr, sz, ud):
        if not trig[0]:
            trig[0] = True
            emu_h.freeze_spi2_busy = True
            emu_h.wdt_timeout_insns = 20_000
            emu_h.wdt_ticks_since_kick = 0

    hw = emu_h.uc.hook_add(UC_HOOK_CODE, _freeze_on_wdm, begin=wdm_va, end=wdm_va)
    sentinel = 0x20027F00
    emu_h.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu_h.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_h.uc.reg_write(UC_ARM_REG_R0, 0x08E00004)
    emu_h.uc.reg_write(UC_ARM_REG_R1, len(gif_bytes))
    emu_h.uc.reg_write(UC_ARM_REG_R2, 1)
    emu_h.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu_h.uc.emu_start(0x080E0 | 1, sentinel, timeout=0, count=5_000_000)
    emu_h.uc.hook_del(hw)
    hang_pc = emu_h.uc.reg_read(UC_ARM_REG_PC)
    assert trig[0] and emu_h.wdt_timed_out
    assert meta["cave_base"] <= hang_pc < meta["cave_base"] + meta["cave_size"]

    emu_saf = emu_h.clone_warm_reset(rststs=0x04)
    emu_saf.boot_to_main_loop()
    assert emu_saf.read_safety_mailbox()["safe_mode"] == 1
    assert emu_saf.read_p3_telemetry()["perf_active"] == 0
    assert emu_saf.read_p4_telemetry(P4_INDEX_ADDR)["cache_magic"] == 0
    assert _step_mainloop_hook(emu_saf) == 0x06E50
    n_t6, mm_t6, _ = _render_frame0_and_check(emu_saf, 0x08E00004, len(gif_bytes), ref_565[0])
    assert n_t6 == 20 and mm_t6 == 0
    assert emu_saf.read_p5_telemetry()["p5_fast_frames"] == 0 and emu_saf.read_p5_telemetry()["p5_fallback_frames"] == 1
    out["test6_spi2_freeze_wdt_safemode"] = {"passed": True, "hang_pc": f"0x{hang_pc:08X}", "safe_mode": 1, "mm": 0}

    # TEST 7: HardFault -> Cleared P3/P4/P5 -> Safe Mode
    emu_f = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_f.boot_to_main_loop()
    assert _step_mainloop_hook(emu_f) == 0x06E50
    _render_frame0_and_check(emu_f, 0x08E00004, len(gif_bytes), ref_565[0])
    assert emu_f.inject_hardfault(fault_pc=0x0002D801, fault_lr=0x00003861)
    assert emu_f.read_p3_telemetry()["perf_active"] == 0
    assert emu_f.read_p4_telemetry(P4_INDEX_ADDR)["cache_magic"] == 0
    emu_f_saf = emu_f.clone_warm_reset(rststs=0x20)
    emu_f_saf.boot_to_main_loop()
    assert emu_f_saf.read_safety_mailbox()["safe_mode"] == 1
    _, mm_t7, _ = _render_frame0_and_check(emu_f_saf, 0x08E00004, len(gif_bytes), ref_565[0])
    assert mm_t7 == 0 and emu_f_saf.read_p5_telemetry()["p5_fallback_frames"] == 1
    out["test7_hardfault_safemode"] = {"passed": True, "safe_mode": 1, "mm": 0}

    # TEST 8: 3x Bootloop -> Safe Mode
    emu_b = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01)
    for exp in (1, 2, 3):
        emu_b.boot_to_main_loop()
        assert emu_b.read_safety_mailbox()["boot_fail_count"] == exp
        emu_b = emu_b.clone_warm_reset(rststs=0x20)
    emu_b.boot_to_main_loop()
    mb8 = emu_b.read_safety_mailbox()
    assert mb8["safe_mode"] == 1 and mb8["last_fault_kind"] == 3 and emu_b.wdt_enabled is False
    out["test8_bootloop_3x_safemode"] = {"passed": True, "boot_fail_count": 3, "safe_mode": 1}

    # TEST 9: LDROM ISP Recovery (Normal + Safe Mode)
    def _verify_ldrom(emu_t):
        pkt = b"\x5A\xA5\xFA\x00" + b"\x00" * 64
        emu_t.uc.mem_write(0x20000738, pkt)
        emu_t.uc.mem_write(0x20000335, b"\x00")
        emu_t.uc.mem_write(0x2000032C, b"\x01")
        emu_t.ldrom_boot_requested = False
        emu_t.wdt_enabled_at_ldrom_entry = None
        emu_t.uc.emu_start(0x06E4C | 1, 0x06E50, timeout=0, count=100_000)
        assert emu_t.ldrom_boot_requested is True
        assert emu_t.wdt_enabled_at_ldrom_entry is False
        assert emu_t.read_p3_telemetry()["perf_active"] == 0
        assert emu_t.read_p4_telemetry(P4_INDEX_ADDR)["cache_magic"] == 0

    emu_n = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes)
    emu_n.boot_to_main_loop()
    assert _step_mainloop_hook(emu_n) == 0x06E50
    _verify_ldrom(emu_n)
    _verify_ldrom(emu_saf)
    out["test9_ldrom_isp_recovery"] = {"passed": True, "normal": True, "safe": True}
    return out


def _dispatch(job_name):
    if job_name == "group_a":
        return ("group_a", _group_a_boot_and_pet())
    if job_name == "anime_p5_0":
        return ("anime_p5_0", _group_b_anime_f0_f36(("p5", 0)))
    if job_name == "anime_p5_36":
        return ("anime_p5_36", _group_b_anime_f0_f36(("p5", 36)))
    if job_name == "anime_stk_0":
        return ("anime_stk_0", _group_b_anime_f0_f36(("stock", 0)))
    if job_name == "anime_stk_36":
        return ("anime_stk_36", _group_b_anime_f0_f36(("stock", 36)))
    if job_name == "group_c":
        return ("group_c", _group_c_synthetic_edge_cases())
    if job_name == "group_d":
        return ("group_d", _group_d_10mb_and_safety())
    raise ValueError(job_name)


def run_all_tests():
    t0 = time.time()
    jobs = ["group_a", "group_c", "group_d", "anime_p5_0", "anime_p5_36", "anime_stk_0", "anime_stk_36"]
    ctx = multiprocessing.get_context("fork")
    with concurrent.futures.ProcessPoolExecutor(max_workers=4, mp_context=ctx) as pool:
        res_map = dict(pool.map(_dispatch, jobs))

    p5_f0, p5_f36 = res_map["anime_p5_0"], res_map["anime_p5_36"]
    stk_f0, stk_f36 = res_map["anime_stk_0"], res_map["anime_stk_36"]
    assert p5_f0["fb_sha"] == stk_f0["fb_sha"], "Anime F0 SHA mismatch!"
    assert p5_f36["fb_sha"] == stk_f36["fb_sha"], "Anime F36 SHA mismatch!"
    assert p5_f0["set_window"] == 320, f"Expected F0 SetWindow=320, got {p5_f0['set_window']}"
    assert p5_f36["set_window"] == 320, f"Expected F36 SetWindow=320, got {p5_f36['set_window']}"
    assert p5_f0["est_ms_192mhz"] < 100.0, f"Expected F0 <100ms, got {p5_f0['est_ms_192mhz']}"
    assert p5_f36["est_ms_192mhz"] < 100.0, f"Expected F36 <100ms, got {p5_f36['est_ms_192mhz']}"

    elapsed = round(time.time() - t0, 2)
    ga = res_map["group_a"]
    gc = res_map["group_c"]
    gd = res_map["group_d"]

    print(f"[PASS] Test 1: Cold Boot + Splash Dual-Gate (mm=0, p5_fallback={ga['test1_cold_boot_dual_gate']['splash_p5_fallback']})")
    t2 = ga["test2_pet_v3_20frame_golden"]
    print(f"[PASS] Test 2: Pet v3 20F FIFO (mm=0, win={t2['avg_set_window']}, spi2={t2['avg_spi2_bytes']:,.0f}B, insns={t2['avg_insns']:,.0f}, ~{t2['avg_est_ms_192mhz']}ms)")
    print(f"[PASS] Test 3: Anime 5.bmp F0/F36 Bit-Exact (F0 win {stk_f0['set_window']}->320, spi2 {stk_f0['spi2_bytes']:,}->{p5_f0['spi2_bytes']:,}B, {stk_f0['est_ms_192mhz']}->{p5_f0['est_ms_192mhz']}ms; F36 {stk_f36['est_ms_192mhz']}->{p5_f36['est_ms_192mhz']}ms)")
    print(f"[PASS] Test 4: Edge Cases Parity (Holes/Disp2, Interlace/LCT, ClipRect 4-Edge, Landscape 320x240, 300F/1050F)")
    print(f"[PASS] Test 5: 10 MB Slot + Legacy Fallback + Erase Bounds/WDT ({gd['test5_10mb_slot_and_erase_safety']})")
    print(f"[PASS] Test 6: SPI2 Freeze (PC={gd['test6_spi2_freeze_wdt_safemode']['hang_pc']}) -> WDT Reset -> Safe Mode")
    print(f"[PASS] Test 7: HardFault -> Cleared P3/P4/P5 -> Safe Mode")
    print(f"[PASS] Test 8: 3x Early Boot Fails -> Auto Safe Mode")
    print(f"[PASS] Test 9: LDROM ISP Recovery (Normal + Safe Mode)")

    report = {
        "elapsed_sec": elapsed,
        "workers": 4,
        "all_passed": True,
        "tests": {
            "test1_cold_boot_dual_gate": ga["test1_cold_boot_dual_gate"],
            "test2_pet_v3_20frame_golden": t2,
            "test3_anime_5bmp_f0_f36": {
                "passed": True,
                "f0_stock": stk_f0,
                "f0_p5": p5_f0,
                "f36_stock": stk_f36,
                "f36_p5": p5_f36,
            },
            "test4_synthetic_edge_cases": gc,
            "test5_10mb_slot_and_erase_safety": gd["test5_10mb_slot_and_erase_safety"],
            "test6_spi2_freeze_wdt_safemode": gd["test6_spi2_freeze_wdt_safemode"],
            "test7_hardfault_safemode": gd["test7_hardfault_safemode"],
            "test8_bootloop_3x_safemode": gd["test8_bootloop_3x_safemode"],
            "test9_ldrom_isp_recovery": gd["test9_ldrom_isp_recovery"],
        },
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nALL 9 PHASE 5 TESTS (4-CORE PARALLEL) PASSED in {elapsed:.2f}s -> saved {REPORT_PATH}")


if __name__ == "__main__":
    run_all_tests()
