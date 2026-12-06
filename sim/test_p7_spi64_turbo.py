#!/usr/bin/env python3
"""Phase 7 Multi-Process Unicorn Suite: Route 2 (64 MHz 16-bit PDMA + Turbo -O3 LZW + 10 MB)."""

import concurrent.futures
import hashlib
import io
import json
import multiprocessing
import os
import random
import struct
import time

from PIL import Image
from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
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

PATCHED_BIN_PATH = "/root/k360-fw-patch/build/k360_p7_spi64_turbo.bin"
P6_BIN_PATH = "/root/k360-fw-patch/build/k360_p6_pdma_lzw.bin"
META_JSON_PATH = "/root/k360-fw-patch/build/k360_p7_meta.json"
GOLDEN_JSON_PATH = "/root/k360-fw-patch/golden/golden_pet_v3.json"
REPORT_PATH = "/root/k360-fw-patch/build/p7_test_report.json"

P3_PERF_MAGIC = 0xA55A0001
P4_CACHE_MAGIC = 0x50344958
P4_INDEX_ADDR = 0x2001B000
SPI2_INSNS_PER_BYTE = 32  # 192 MHz CPU / 48 MHz SPI2 base clock ratio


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


def _make_opaque_test_gif(colors=64, high_entropy=False, frames=2, seed=42):
    """Build deterministic non-interlaced opaque 240x320 GIF (matches fixed GUI exporter)."""
    rng = random.Random(seed)
    imgs = []
    for fi in range(frames):
        im = Image.new("RGB", (240, 320))
        px = []
        shift = fi * 19
        for y in range(320):
            for x in range(240):
                if high_entropy:
                    r = (x * 255 // 239 + (((x + shift) ^ y) & 31) + rng.randint(0, 15)) & 255
                    g = (y * 255 // 319 + (((x + shift) * 3 + y * 5) & 63)) & 255
                    b = ((((x + shift) * x + y * y) >> 6) + rng.randint(0, 20)) & 255
                else:
                    band = (((x + shift) // 24) + (y // 32)) % 8
                    r = (band * 31 + ((x + shift) // 4)) & 255
                    g = ((7 - band) * 31 + (y // 5)) & 255
                    b = ((band * 19 + (x + shift + y) // 8)) & 255
                px.append((r, g, b))
        im.putdata(px)
        dither = Image.Dither.FLOYDSTEINBERG if high_entropy else Image.Dither.NONE
        ip = im.convert("P", palette=Image.Palette.ADAPTIVE, colors=colors, dither=dither)
        imgs.append(ip)
    buf = io.BytesIO()
    imgs[0].save(
        buf,
        format="GIF",
        save_all=True,
        append_images=imgs[1:],
        duration=20,
        loop=0,
        disposal=1,
        optimize=False,
        interlace=False,
    )
    return buf.getvalue()


def _lzw_encode_full(pixels, min_code_size=8, periodic_clear=False, deferred_clear_cap=None, omit_eoi=False):
    """Full variable-bit-width GIF LZW encoder supporting 9->12 bits, KwKwK, and deferred clear."""
    clr = 1 << min_code_size
    eoi = clr + 1
    out = bytearray()
    bit_buf = 0
    bit_cnt = 0

    def emit(code, width):
        nonlocal bit_buf, bit_cnt
        bit_buf |= (code & ((1 << width) - 1)) << bit_cnt
        bit_cnt += width
        while bit_cnt >= 8:
            out.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_cnt -= 8

    code_size = min_code_size + 1
    next_code = clr + 2
    limit = 1 << code_size
    table = {(i,): i for i in range(clr)}
    emit(clr, code_size)
    emitted_since_clear = 0

    if pixels:
        cur = (pixels[0] & (clr - 1),)
        for px in pixels[1:]:
            k = px & (clr - 1)
            nxt = cur + (k,)
            if nxt in table:
                cur = nxt
            else:
                emit(table[cur], code_size)
                emitted_since_clear += 1
                if next_code < 4096:
                    table[nxt] = next_code
                    next_code += 1
                    if next_code > limit and code_size < 12:
                        code_size += 1
                        limit <<= 1
                elif periodic_clear or (deferred_clear_cap and emitted_since_clear >= deferred_clear_cap):
                    emit(clr, code_size)
                    table = {(i,): i for i in range(clr)}
                    code_size = min_code_size + 1
                    next_code = clr + 2
                    limit = 1 << code_size
                    emitted_since_clear = 0
                cur = (k,)
        emit(table[cur], code_size)

    if not omit_eoi:
        emit(eoi, code_size)
    if bit_cnt > 0:
        out.append(bit_buf & 0xFF)

    blocks = bytearray()
    for off in range(0, len(out), 255):
        chunk = out[off : off + 255]
        blocks.append(len(chunk))
        blocks.extend(chunk)
    blocks.append(0)
    return bytes(blocks)


def _make_synthetic_gif(
    width=240,
    height=320,
    gct_rgb=None,
    frames=None,
    pad_comment_bytes=0,
    min_code_size=8,
):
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
        mcs = fr.get("min_code_size", min_code_size)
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
            ip |= 0x80 | lct_bits
            tmp = bytearray()
            for r, g, b in list(lct_rgb) + [(0, 0, 0)] * ((1 << (lct_bits + 1)) - len(lct_rgb)):
                tmp.extend(bytes((r, g, b)))
            lct_bytes = bytes(tmp)

        buf.extend(struct.pack("<BHHHHB", 0x2C, x, y, w, h, ip))
        buf.extend(lct_bytes)
        buf.append(mcs)
        buf.extend(
            _lzw_encode_full(
                pixels,
                min_code_size=mcs,
                deferred_clear_cap=fr.get("deferred_clear_cap"),
                omit_eoi=fr.get("omit_eoi", False),
            )
        )

    buf.append(0x3B)
    return bytes(buf)


def _load_common():
    stock_fw = open(STOCK_LCD_PATH, "rb").read()
    p6_fw = open(P6_BIN_PATH, "rb").read()
    patched_fw = open(PATCHED_BIN_PATH, "rb").read()
    meta = json.load(open(META_JSON_PATH, "r", encoding="utf-8"))
    flash = open(STOCK_FLASH_PATH, "rb").read()
    gif_bytes = open(DEFAULT_GIF_PATH, "rb").read()
    golden = json.load(open(GOLDEN_JSON_PATH, "r", encoding="utf-8"))
    return stock_fw, p6_fw, patched_fw, meta, flash, gif_bytes, golden


def _group_a_boot_and_pet():
    _, _, patched_fw, meta, flash, gif_bytes, golden = _load_common()
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)
    ref_565 = [[rgb888_to_rgb565(*px) for px in f] for f in ref_frames]
    out = {}

    # TEST 1: Cold Boot + Splash Dual-Gate + Stock Clock Baseline Verification
    emu = K360Emulator(
        patched_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        rststs_init=0x01,
        simulate_spi2_fifo=True,
        spi2_insns_per_byte=SPI2_INSNS_PER_BYTE,
        dynamic_spi2_clock=True,
    )
    boot_info = emu.boot_to_main_loop()
    assert (emu.clksel2 & 0x0C00) == 0x0800
    assert emu.spi2_clkdiv == 1
    assert ((emu.spi2_ctl >> 8) & 0x1F) == 8
    assert emu.read_p3_telemetry()["perf_active"] == 0
    assert emu.read_p4_telemetry(P4_INDEX_ADDR)["cache_magic"] == 0
    assert emu.read_p6_telemetry()["p6_pdma_xfers"] == 0
    assert emu.read_p7_telemetry()["p7_oc64_frames"] == 0

    splash_fn = int(meta["symbols"]["safety_splash_show_gif"], 16)
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.reset_frame_counters()
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(splash_fn, r0=0x08E00004, r1=len(gif_bytes), r2=1)
    splash_mm = sum(1 for a, b in zip(emu.fb, ref_565[0]) if a != b)
    p5_splash = emu.read_p5_telemetry()
    p6_splash = emu.read_p6_telemetry()
    p7_splash = emu.read_p7_telemetry()
    assert splash_mm == 0
    assert p5_splash["p5_fast_frames"] == 0 and p5_splash["p5_fallback_frames"] == 1
    assert p6_splash["p6_pdma_xfers"] == 0 and p6_splash["p6_lzw_fast_frames"] == 0
    assert p7_splash["p7_oc64_frames"] == 0 and emu.spi2_oc64_bytes == 0

    assert _step_mainloop_hook(emu) == 0x06E50
    assert emu.read_p3_telemetry()["perf_active"] == P3_PERF_MAGIC
    out["test1_cold_boot_dual_gate"] = {
        "passed": True,
        "boot_insns": boot_info["boot_insns"],
        "splash_mm": splash_mm,
        "splash_p6_pdma_xfers": p6_splash["p6_pdma_xfers"],
        "splash_p7_oc64_frames": p7_splash["p7_oc64_frames"],
    }

    # TEST 2: Pet v3 20-Frame Golden Regression (stays 48 MHz 8-bit on transparent frames, Turbo O3 LZW)
    emu2 = K360Emulator(
        patched_fw,
        spiflash_bytes=flash,
        custom_gif_bytes=gif_bytes,
        rststs_init=0x01,
        wdt_timeout_insns=25_000_000,
        simulate_spi2_fifo=True,
        spi2_insns_per_byte=SPI2_INSNS_PER_BYTE,
        dynamic_spi2_clock=True,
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
        assert emu2._spi2_current_hz() == 48_000_000 and ((emu2.spi2_ctl >> 8) & 0x1F) == 8
        tot_insns += emu2.insn_count
        tot_win += emu2.set_window_calls
        tot_spi2 += emu2.spi2_tx_bytes
        cur_t = struct.unpack("<I", emu2.uc.mem_read(0x20000420, 4))[0]
        emu2.uc.mem_write(0x20000420, struct.pack("<I", (cur_t + 500) & 0xFFFFFFFF))
        assert _step_mainloop_hook(emu2) == 0x06E50
        assert not emu2.wdt_timed_out

    p4_2 = emu2.read_p4_telemetry(P4_INDEX_ADDR)
    p6_2 = emu2.read_p6_telemetry()
    p7_2 = emu2.read_p7_telemetry()
    avg_ms = tot_insns / 20 / 192000.0
    assert p4_2["index_builds"] == 1 and p4_2["fast_frames"] == 20 and p4_2["fallback_frames"] == 0
    assert p6_2["p6_lzw_fast_frames"] == 20 and p6_2["p6_pdma_xfers"] > 0
    assert p7_2["p7_oc64_frames"] == 1 and p7_2["p7_fast_vstream_frames"] == 20
    assert avg_ms < 16.45, f"Expected Pet v3 faster than P6 16.45ms, got {avg_ms:.2f}ms"
    out["test2_pet_v3_20frame_golden"] = {
        "passed": True,
        "frames": 20,
        "mismatches": 0,
        "p6_lzw_fast_frames": p6_2["p6_lzw_fast_frames"],
        "p6_pdma_xfers": p6_2["p6_pdma_xfers"],
        "p7_oc64_frames": p7_2["p7_oc64_frames"],
        "p7_fast_vstream_frames": p7_2["p7_fast_vstream_frames"],
        "avg_insns": round(tot_insns / 20, 1),
        "avg_est_ms_192mhz": round(avg_ms, 2),
        "avg_set_window": round(tot_win / 20, 1),
        "avg_spi2_bytes": round(tot_spi2 / 20, 1),
    }
    return out


def _single_frame_bench(gif_bytes, tag, fw_kind, fi, sim_fifo=True, dyn=True, susp=False):
    stock_fw, p6_fw, p7_fw, _, flash, _, _ = _load_common()
    fw = {"stock": stock_fw, "p6": p6_fw, "p7": p7_fw}[fw_kind]
    emu = K360Emulator(
        fw,
        spiflash_bytes=flash,
        rststs_init=0x01 if fw_kind != "stock" else 0x00,
        wdt_timeout_insns=150_000_000,
        simulate_spi2_fifo=sim_fifo,
        spi2_insns_per_byte=SPI2_INSNS_PER_BYTE,
        dynamic_spi2_clock=dyn,
        include_suspitv=susp,
    )
    emu.load_gif_at(0x00400000, gif_bytes)
    emu.boot_to_main_loop()
    if fw_kind != "stock":
        assert _step_mainloop_hook(emu) == 0x06E50
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu.call_thumb(0x080E0, r0=0x08400004, r1=len(gif_bytes), r2=1, max_insns=150_000_000)
    emu.reset_frame_counters()
    emu.uc.mem_write(0x200000B4, struct.pack("<I", fi))
    emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu.call_thumb(0x080E0, r0=0x08400004, r1=len(gif_bytes), r2=1, max_insns=150_000_000)
    assert not emu.wdt_timed_out and len(emu.fault_events) == 0
    fb_sha = hashlib.sha256(struct.pack("<76800H", *emu.fb)).hexdigest()
    res = {
        "tag": tag,
        "fw": fw_kind,
        "sim_fifo": sim_fifo,
        "dynamic_clock": dyn,
        "include_suspitv": susp,
        "frame": fi,
        "gif_size": len(gif_bytes),
        "insns": emu.insn_count,
        "est_ms_192mhz": round(emu.insn_count / 192000.0, 2),
        "est_fps_max": round(192_000_000.0 / emu.insn_count, 2),
        "set_window": emu.set_window_calls,
        "spi2_bytes": emu.spi2_tx_bytes,
        "ramwr_pixels": emu.ramwr_pixels,
        "oc64_bytes": emu.spi2_oc64_bytes,
        "spi2_16bit_words": emu.spi2_16bit_words,
        "spi2_max_hz_seen": emu.spi2_max_hz_seen,
        "end_clksel2_spi2sel": (emu.clksel2 >> 10) & 3,
        "end_clkdiv": emu.spi2_clkdiv,
        "end_dwidth": (emu.spi2_ctl >> 8) & 0x1F,
        "fb_sha": fb_sha,
    }
    if fw_kind in ("p6", "p7"):
        res["p6"] = emu.read_p6_telemetry()
    if fw_kind == "p7":
        res["p7"] = emu.read_p7_telemetry()
    return res


def _group_c_synthetic_edge_and_lzw_stress():
    stock_fw, _, patched_fw, _, flash, _, _ = _load_common()

    def _run_pair(gif_blob, indices, bg_clear=True):
        s_emu = K360Emulator(stock_fw, spiflash_bytes=flash)
        s_emu.boot_to_main_loop()
        p_emu = K360Emulator(
            patched_fw,
            spiflash_bytes=flash,
            simulate_spi2_fifo=True,
            spi2_insns_per_byte=SPI2_INSNS_PER_BYTE,
            dynamic_spi2_clock=True,
        )
        p_emu.boot_to_main_loop()
        assert _step_mainloop_hook(p_emu) == 0x06E50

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
            assert p_emu.cs_pin == 1 and ((p_emu.spi2_ctl >> 8) & 0x1F) == 8
        return p_emu

    def _call_draw_sub_pos(emu, gif_addr, gif_len, x0, y0, fi):
        sp0 = emu.uc.reg_read(UC_ARM_REG_SP)
        sp_call = sp0 - 8
        emu.uc.mem_write(sp_call, struct.pack("<II", fi, 0))
        emu.uc.reg_write(UC_ARM_REG_SP, sp_call)
        emu.uc.reg_write(UC_ARM_REG_R3, y0 & 0xFFFFFFFF)
        r = emu.call_thumb(0x037B4, r0=gif_addr, r1=gif_len, r2=x0 & 0xFFFFFFFF, r3=y0 & 0xFFFFFFFF)
        emu.uc.reg_write(UC_ARM_REG_SP, sp0)
        return r

    # 4A: Transparent holes + Disposal=2
    holes_px = [
        0 if ((10 <= x < 25) or (50 <= x < 65) or (90 <= x < 105)) else (1 + ((x + y) % 5))
        for y in range(40)
        for x in range(120)
    ]
    holes_gif = _make_synthetic_gif(
        frames=[
            {"x": 0, "y": 0, "w": 240, "h": 320, "color_idx": 4, "disp": 1, "delay": 5},
            {"x": 20, "y": 20, "w": 120, "h": 40, "pixels": holes_px, "trans_idx": 0, "disp": 2, "delay": 5},
            {"x": 30, "y": 25, "w": 50, "h": 20, "color_idx": 2, "disp": 2, "delay": 5},
            {"x": 20, "y": 20, "w": 120, "h": 40, "pixels": holes_px, "trans_idx": 0, "disp": 1, "delay": 5},
        ]
    )
    p_4a = _run_pair(holes_gif, (0, 1, 2, 3))
    assert p_4a.read_p6_telemetry()["p6_lzw_fast_frames"] == 4 and p_4a.read_p5_telemetry()["p5_fallback_frames"] == 0
    assert p_4a.read_p7_telemetry()["p7_oc64_frames"] == 3  # F0, F1 (disp=2 paint_trans_bg=1), F2 use 64 MHz Kernel A; F3 (disp=1 trans_idx=0) uses 48 MHz Kernel B

    # 4B: Interlaced + LCT
    inter_px = [(1 + (y % 6)) if (x % 9) else 0 for y in range(64) for x in range(48)]
    inter_gif = _make_synthetic_gif(
        frames=[
            {
                "x": 10,
                "y": 10,
                "w": 48,
                "h": 64,
                "pixels": inter_px,
                "trans_idx": 0,
                "interlace": True,
                "lct": [(0, 0, 0), (255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 0), (255, 0, 255), (0, 255, 255), (255, 255, 255)],
            }
        ]
    )
    p_4b = _run_pair(inter_gif, (0,))
    assert p_4b.read_p6_telemetry()["p6_lzw_fast_frames"] == 1 and p_4b.read_p6_telemetry()["p6_fullframe_frames"] == 0

    # 4C: ClipRect 4-edge clipping (falls back cleanly to pf_get_data without direct_vstream!)
    clip_px = [1 + ((x + y * 3) % 6) for y in range(64) for x in range(48)]
    clip_gif = _make_synthetic_gif(
        frames=[{"x": 0, "y": 0, "w": 48, "h": 64, "pixels": clip_px, "trans_idx": None, "disp": 1}]
    )
    s_clip = K360Emulator(stock_fw, spiflash_bytes=flash)
    s_clip.boot_to_main_loop()
    p_clip = K360Emulator(patched_fw, spiflash_bytes=flash, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    p_clip.boot_to_main_loop()
    assert _step_mainloop_hook(p_clip) == 0x06E50
    _load_flash_blob(s_clip, 0x00E00000, struct.pack("<I", len(clip_gif)) + clip_gif)
    _load_flash_blob(p_clip, 0x00E00000, struct.pack("<I", len(clip_gif)) + clip_gif)
    for pos in ((-15, -20), (210, 290)):
        _call_draw_sub_pos(s_clip, 0x08E00004, len(clip_gif), pos[0], pos[1], 0)
        _call_draw_sub_pos(p_clip, 0x08E00004, len(clip_gif), pos[0], pos[1], 0)
        assert hashlib.sha256(struct.pack("<76800H", *p_clip.fb)).hexdigest() == hashlib.sha256(struct.pack("<76800H", *s_clip.fb)).hexdigest()
    assert p_clip.read_p6_telemetry()["p6_lzw_fast_frames"] == 2
    assert p_clip.read_p7_telemetry()["p7_fast_vstream_frames"] == 0

    # 4D: Landscape 320x240 Full-Frame Single SetWindow + 64 MHz 16-bit PDMA
    land_px = [
        4 if (x == 0 or x == 319 or y == 0 or y == 239) else (1 + ((x // 16 + y // 16) % 5))
        for y in range(240)
        for x in range(320)
    ]
    land_gif = _make_synthetic_gif(
        width=320,
        height=240,
        frames=[{"x": 0, "y": 0, "w": 320, "h": 240, "pixels": land_px, "disp": 1}],
    )
    s_land = K360Emulator(stock_fw, spiflash_bytes=flash)
    s_land.boot_to_main_loop()
    p_land = K360Emulator(patched_fw, spiflash_bytes=flash, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    p_land.boot_to_main_loop()
    assert _step_mainloop_hook(p_land) == 0x06E50
    s_land.uc.mem_write(0x200000AA, b"\x01")
    p_land.uc.mem_write(0x200000AA, b"\x01")
    s_land.call_thumb(0x00DF9, r0=1)
    p_land.call_thumb(0x00DF9, r0=1)
    assert (p_land.madctl & 0x20) != 0
    _load_flash_blob(s_land, 0x00E00000, struct.pack("<I", len(land_gif)) + land_gif)
    _load_flash_blob(p_land, 0x00E00000, struct.pack("<I", len(land_gif)) + land_gif)
    s_land.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    p_land.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    s_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    p_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    s_land.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    p_land.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    p_land.reset_frame_counters()
    s_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    p_land.call_thumb(0x080E0, r0=0x08E00004, r1=len(land_gif), r2=1, max_insns=40_000_000)
    assert hashlib.sha256(struct.pack("<76800H", *p_land.fb)).hexdigest() == hashlib.sha256(struct.pack("<76800H", *s_land.fb)).hexdigest()
    p6_land = p_land.read_p6_telemetry()
    p7_land = p_land.read_p7_telemetry()
    assert p_land.set_window_calls == 1 and p6_land["p6_fullframe_frames"] == 1 and p6_land["p6_pdma_xfers"] == 240
    assert p7_land["p7_oc64_frames"] == 1 and p_land.spi2_16bit_words == 76800
    assert p_land.spi2_clkdiv == 3 and ((p_land.spi2_ctl >> 8) & 0x1F) == 8

    # 4E: LZW Stress (min_code_size=2 4-color + 256-color 4096-entry 12-bit deferred-clear + Disposal=2 PaintBg FullFrame)
    rng = random.Random(20261206)
    gct256 = [(rng.randrange(256), rng.randrange(256), rng.randrange(256)) for _ in range(256)]
    stress_px2 = [(x * 7 + y * 13) % 4 for y in range(60) for x in range(80)]
    stress_px8 = [rng.randrange(256) for _ in range(240 * 120)]
    stress_gif = _make_synthetic_gif(
        width=240,
        height=320,
        gct_rgb=gct256,
        frames=[
            {"x": 0, "y": 0, "w": 80, "h": 60, "pixels": stress_px2, "min_code_size": 2, "disp": 1, "delay": 4},
            {"x": 0, "y": 0, "w": 240, "h": 120, "pixels": stress_px8, "min_code_size": 8, "deferred_clear_cap": 6000, "disp": 1, "delay": 4},
        ],
    )
    p_stress = _run_pair(stress_gif, (0, 1))
    assert p_stress.read_p6_telemetry()["p6_lzw_fast_frames"] == 2 and p_stress.read_p7_telemetry()["p7_oc64_frames"] == 2

    # 4F: 300-frame (P4 fast) & 1050-frame (P4 fallback, P7 LZW+PDMA active)
    f300 = [{"x": 0, "y": 0, "w": 16, "h": 16, "color_idx": (i % 6) + 1, "disp": 1, "delay": 4} for i in range(300)]
    p_300 = _run_pair(_make_synthetic_gif(frames=f300), (0, 299))
    assert p_300.read_p4_telemetry(P4_INDEX_ADDR)["num_frames"] == 300
    assert p_300.read_p6_telemetry()["p6_lzw_fast_frames"] == 2

    f1050 = [{"x": 0, "y": 0, "w": 12, "h": 12, "color_idx": (i % 6) + 1, "disp": 1, "delay": 4} for i in range(1050)]
    p_1050 = _run_pair(_make_synthetic_gif(frames=f1050), (0, 1049))
    assert p_1050.read_p4_telemetry(P4_INDEX_ADDR)["cache_magic"] == 0 and p_1050.read_p4_telemetry(P4_INDEX_ADDR)["fallback_frames"] == 2
    assert p_1050.read_p6_telemetry()["p6_lzw_fast_frames"] == 2

    # 4G: Early-EOI & Truncated LZW Stream during 64 MHz burst MUST restore CS=1, CLKDIV=3, DWIDTH=8
    early_eoi_gif = _make_synthetic_gif(
        width=240,
        height=320,
        frames=[{"x": 0, "y": 0, "w": 240, "h": 320, "pixels": [1 + (i % 5) for i in range(240 * 10)], "disp": 1}],
    )
    trunc0_gif = _make_synthetic_gif(
        width=240,
        height=320,
        frames=[{"x": 0, "y": 0, "w": 240, "h": 320, "pixels": [1 + (i % 5) for i in range(50)], "omit_eoi": True, "disp": 1}],
    )
    trunc2_gif = _make_synthetic_gif(
        width=240,
        height=320,
        frames=[{"x": 0, "y": 0, "w": 240, "h": 320, "pixels": [1 + (i % 5) for i in range(240 * 2 + 50)], "omit_eoi": True, "disp": 1}],
    )
    for bad_tag, blob in (("early_eoi", early_eoi_gif), ("trunc_row0", trunc0_gif), ("trunc_row2", trunc2_gif)):
        ep = K360Emulator(patched_fw, spiflash_bytes=flash, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
        ep.boot_to_main_loop()
        assert _step_mainloop_hook(ep) == 0x06E50
        _load_flash_blob(ep, 0x00400000, struct.pack("<I", len(blob)) + blob)
        ep.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
        ep.call_thumb(0x080E0, r0=0x08400004, r1=len(blob), r2=1)
        ep.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        ep.call_thumb(0x080E0, r0=0x08400004, r1=len(blob), r2=1)
        assert ep.cs_pin == 1, f"{bad_tag} left CS==0"
        assert ep.spi2_clkdiv == 3, f"{bad_tag} left CLKDIV={ep.spi2_clkdiv}"
        assert ((ep.spi2_ctl >> 8) & 0x1F) == 8, f"{bad_tag} left DWIDTH!={8}"
        assert (ep.spi2_pdmactl & 1) == 0 and (ep.pdma_dsct[0]["ctl"] & 3) == 0 and not ep.pdma_active_ch0

    return {
        "passed": True,
        "holes_disp2_fast": p_4a.read_p6_telemetry()["p6_lzw_fast_frames"],
        "interlace_lct_fast": p_4b.read_p6_telemetry()["p6_lzw_fast_frames"],
        "cliprect_fast": p_clip.read_p6_telemetry()["p6_lzw_fast_frames"],
        "landscape_320x240_win": p_land.set_window_calls,
        "landscape_oc64_frames": p7_land["p7_oc64_frames"],
        "landscape_pdma_xfers": p6_land["p6_pdma_xfers"],
        "lzw_stress_mcs2_and_4096_12bit": p_stress.read_p6_telemetry()["p6_lzw_fast_frames"],
        "f1050_p6_lzw_fast": p_1050.read_p6_telemetry()["p6_lzw_fast_frames"],
        "early_eoi_and_trunc_restored": True,
    }


def _group_d_10mb_and_safety():
    stock_fw, _, patched_fw, meta, flash, gif_bytes, _ = _load_common()
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)
    ref_565 = [[rgb888_to_rgb565(*px) for px in f] for f in ref_frames]
    opaque_gif = _make_opaque_test_gif(colors=64, high_entropy=False, frames=2, seed=99)
    out = {}

    # TEST 5: 10 MB Custom Slot + Legacy Fallback + Erase Bounds/WDT
    emu_leg = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    emu_leg.boot_to_main_loop()
    assert _step_mainloop_hook(emu_leg) == 0x06E50
    _load_flash_blob(emu_leg, 0x00400000, b"\xFF" * 32)
    emu_leg.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_leg.call_thumb(0x083C9, r0=1, r1=0)
    emu_leg.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_leg.call_thumb(0x083C9, r0=1, r1=0)
    assert sum(1 for a, b in zip(emu_leg.fb, ref_565[0]) if a != b) == 0
    assert emu_leg.read_p4_telemetry(P4_INDEX_ADDR)["gif_ptr"] == 0x08E00004

    big_base = _make_synthetic_gif(frames=[{"x": 0, "y": 0, "w": 240, "h": 320, "color_idx": 5, "disp": 1, "delay": 5}])
    big_gif = _make_synthetic_gif(
        frames=[{"x": 0, "y": 0, "w": 240, "h": 320, "color_idx": 5, "disp": 1, "delay": 5}],
        pad_comment_bytes=2_200_000 - len(big_base),
    )
    emu_big = K360Emulator(patched_fw, spiflash_bytes=flash, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    emu_big.boot_to_main_loop()
    assert _step_mainloop_hook(emu_big) == 0x06E50
    _load_flash_blob(emu_big, 0x00400000, struct.pack("<I", len(big_gif)) + big_gif)
    emu_big.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_big.call_thumb(0x083C9, r0=1, r1=0)
    emu_big.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_big.call_thumb(0x083C9, r0=1, r1=0)
    assert emu_big.read_p4_telemetry(P4_INDEX_ADDR)["gif_ptr"] == 0x08400004
    assert emu_big.read_p6_telemetry()["p6_fullframe_frames"] == 1
    assert emu_big.read_p7_telemetry()["p7_oc64_frames"] == 1

    emu_stk_big = K360Emulator(stock_fw, spiflash_bytes=flash)
    emu_stk_big.boot_to_main_loop()
    _load_flash_blob(emu_stk_big, 0x00400000, struct.pack("<I", len(big_gif)) + big_gif)
    emu_stk_big.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_stk_big.call_thumb(0x080E0, r0=0x08400004, r1=len(big_gif), r2=1, max_insns=60_000_000)
    emu_stk_big.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_stk_big.call_thumb(0x080E0, r0=0x08400004, r1=len(big_gif), r2=1, max_insns=60_000_000)
    assert hashlib.sha256(struct.pack("<76800H", *emu_big.fb)).hexdigest() == hashlib.sha256(struct.pack("<76800H", *emu_stk_big.fb)).hexdigest()

    emu_er = K360Emulator(patched_fw, spiflash_bytes=flash, rststs_init=0x01)
    emu_er.boot_to_main_loop()
    assert _step_mainloop_hook(emu_er) == 0x06E50
    emu_er.enable_spim_flash_write_stub()
    emu_er.wdt_timeout_insns = 30_000
    emu_er.wdt_ticks_since_kick = 0

    def _inject_c0_and_run(sz_val):
        emu_er.erased_blocks.clear()
        emu_er.flash_writes.clear()
        pkt = struct.pack("<BBBBIB", 0x5A, 0xA5, 0xC0, 0x05, sz_val, 0x00) + b"\x00" * 58
        emu_er.uc.mem_write(0x20000738, pkt)
        emu_er.uc.mem_write(0x20000335, b"\x00")
        emu_er.uc.mem_write(0x2000032C, b"\x01")
        assert _step_mainloop_hook(emu_er) == 0x06E50
        emu_er.call_thumb(0x00F3D, r0=0, max_insns=10_000_000)

    _inject_c0_and_run(0x0001FFFE)
    assert [a for a, _ in emu_er.erased_blocks] == [0x08400000, 0x08410000, 0x08420000]
    kicks_before = emu_er.wdt_reset_count
    _inject_c0_and_run(4 * 1024 * 1024)
    assert not emu_er.wdt_timed_out and len(emu_er.erased_blocks) == 65 and (emu_er.wdt_reset_count - kicks_before) >= 65
    _inject_c0_and_run(11 * 1024 * 1024)
    assert len(emu_er.erased_blocks) == 0 and emu_er.uc.mem_read(0x2000036D, 1)[0] == 0xFF
    out["test5_10mb_slot_and_erase_safety"] = {"passed": True, "erase_4mb_kicks": emu_er.wdt_reset_count - kicks_before}

    # TEST 6: Mid-64MHz-Burst PDMA Stall -> WDT Reset -> Auto Safe Mode at Stock 48 MHz 8-bit
    draw_va = int(meta["symbols"]["p7_draw_from_file"], 16)
    ff_va = int(meta["symbols"]["p7_draw_fullframe_fast"], 16)
    sentinel = 0x20027F00

    emu_p = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    emu_p.boot_to_main_loop()
    assert _step_mainloop_hook(emu_p) == 0x06E50
    _load_flash_blob(emu_p, 0x00400000, struct.pack("<I", len(opaque_gif)) + opaque_gif)
    emu_p.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_p.call_thumb(0x080E0, r0=0x08400004, r1=len(opaque_gif), r2=1)
    trig_p = [False]

    def _freeze_on_p7_pdma(uc, addr, sz, ud):
        if not trig_p[0]:
            trig_p[0] = True
            emu_p.freeze_pdma = True
            emu_p.wdt_timeout_insns = 80_000
            emu_p.wdt_ticks_since_kick = 0

    hw_p = emu_p.uc.hook_add(UC_HOOK_CODE, _freeze_on_p7_pdma, begin=ff_va, end=ff_va)
    emu_p.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu_p.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_p.uc.reg_write(UC_ARM_REG_R0, 0x08400004)
    emu_p.uc.reg_write(UC_ARM_REG_R1, len(opaque_gif))
    emu_p.uc.reg_write(UC_ARM_REG_R2, 1)
    emu_p.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu_p.uc.emu_start(0x080E0 | 1, sentinel, timeout=0, count=5_000_000)
    emu_p.uc.hook_del(hw_p)
    hang_pc = emu_p.uc.reg_read(UC_ARM_REG_PC)
    assert trig_p[0] and emu_p.wdt_timed_out and meta["cave_base"] <= hang_pc < meta["cave_base"] + meta["cave_size"]
    assert emu_p.spi2_clkdiv == 2 and ((emu_p.spi2_ctl >> 8) & 0x1F) == 16

    emu_psaf = emu_p.clone_warm_reset(rststs=0x04)
    emu_psaf.boot_to_main_loop()
    assert emu_psaf.read_safety_mailbox()["safe_mode"] == 1
    assert _step_mainloop_hook(emu_psaf) == 0x06E50
    assert (emu_psaf.clksel2 & 0x0C00) == 0x0800 and emu_psaf.spi2_clkdiv == 1 and ((emu_psaf.spi2_ctl >> 8) & 0x1F) == 8
    _, mm_t6, _ = _render_frame0_and_check(emu_psaf, 0x08E00004, len(gif_bytes), ref_565[0])
    assert mm_t6 == 0 and emu_psaf.read_p6_telemetry()["p6_pdma_xfers"] == 0 and emu_psaf.read_p7_telemetry()["p7_oc64_frames"] == 0
    out["test6_pdma_64mhz_stall_wdt_safemode"] = {"passed": True, "hang_pc": f"0x{hang_pc:08X}", "safe_mode": 1, "mm": 0}

    # TEST 7: Mid-64MHz-Burst SPI2 Freeze -> WDT Reset -> Auto Safe Mode
    emu_s = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    emu_s.boot_to_main_loop()
    assert _step_mainloop_hook(emu_s) == 0x06E50
    _load_flash_blob(emu_s, 0x00400000, struct.pack("<I", len(opaque_gif)) + opaque_gif)
    emu_s.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_s.call_thumb(0x080E0, r0=0x08400004, r1=len(opaque_gif), r2=1)
    trig_s = [False]

    def _freeze_on_p7_spi2(uc, addr, sz, ud):
        if not trig_s[0]:
            trig_s[0] = True
            emu_s.freeze_spi2_busy = True
            emu_s.wdt_timeout_insns = 80_000
            emu_s.wdt_ticks_since_kick = 0

    hw_s = emu_s.uc.hook_add(UC_HOOK_CODE, _freeze_on_p7_spi2, begin=draw_va, end=draw_va)
    emu_s.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu_s.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_s.uc.reg_write(UC_ARM_REG_R0, 0x08400004)
    emu_s.uc.reg_write(UC_ARM_REG_R1, len(opaque_gif))
    emu_s.uc.reg_write(UC_ARM_REG_R2, 1)
    emu_s.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu_s.uc.emu_start(0x080E0 | 1, sentinel, timeout=0, count=5_000_000)
    emu_s.uc.hook_del(hw_s)
    assert trig_s[0] and emu_s.wdt_timed_out
    emu_ssaf = emu_s.clone_warm_reset(rststs=0x04)
    emu_ssaf.boot_to_main_loop()
    assert emu_ssaf.read_safety_mailbox()["safe_mode"] == 1
    assert (emu_ssaf.clksel2 & 0x0C00) == 0x0800 and emu_ssaf.spi2_clkdiv == 1 and ((emu_ssaf.spi2_ctl >> 8) & 0x1F) == 8
    out["test7_spi2_freeze_wdt_safemode"] = {"passed": True, "safe_mode": 1}

    # TEST 8: HardFault Mid-64MHz-16bit-Burst -> PDMA Disarmed + Stock 48 MHz 8-bit Restore + Safe Mode
    emu_f = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    emu_f.boot_to_main_loop()
    assert _step_mainloop_hook(emu_f) == 0x06E50
    _load_flash_blob(emu_f, 0x00400000, struct.pack("<I", len(opaque_gif)) + opaque_gif)
    emu_f.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_f.call_thumb(0x080E0, r0=0x08400004, r1=len(opaque_gif), r2=1)

    caught_mid_burst = [False]
    span_va = int(meta["symbols"]["p7_draw_span_fast"], 16)

    def _stop_mid_64mhz_burst(uc, addr, sz, ud):
        if not caught_mid_burst[0] and emu_f.spi2_clkdiv == 2 and ((emu_f.spi2_ctl >> 8) & 0x1F) == 16 and emu_f.pdma_xfers >= 2 and (emu_f.pdma_chctl & 1) == 1:
            caught_mid_burst[0] = True
            uc.emu_stop()

    hw_f = emu_f.uc.hook_add(UC_HOOK_BLOCK, _stop_mid_64mhz_burst, begin=ff_va, end=span_va)
    emu_f.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")
    emu_f.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_f.uc.reg_write(UC_ARM_REG_R0, 0x08400004)
    emu_f.uc.reg_write(UC_ARM_REG_R1, len(opaque_gif))
    emu_f.uc.reg_write(UC_ARM_REG_R2, 1)
    emu_f.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emu_f.uc.emu_start(0x080E0 | 1, sentinel, timeout=0, count=10_000_000)
    emu_f.uc.hook_del(hw_f)
    assert caught_mid_burst[0], "Failed to trap mid-64MHz-16bit-burst!"
    assert (emu_f.clksel2 & 0x0C00) == 0x0400 and emu_f.spi2_clkdiv == 2 and ((emu_f.spi2_ctl >> 8) & 0x1F) == 16 and (emu_f.pdma_chctl & 1) == 1

    fault_pc_snap = emu_f.uc.reg_read(UC_ARM_REG_PC) | 1
    assert emu_f.inject_hardfault(fault_pc=fault_pc_snap, fault_lr=0x00003861)
    assert (emu_f.pdma_chctl & 1) == 0 and (emu_f.spi2_pdmactl & 1) == 0
    assert (emu_f.clksel2 & 0x0C00) == 0x0800 and emu_f.spi2_clkdiv == 1 and ((emu_f.spi2_ctl >> 8) & 0x1F) == 8
    assert emu_f.cs_pin == 1
    assert emu_f.read_p3_telemetry()["perf_active"] == 0 and emu_f.read_p4_telemetry(P4_INDEX_ADDR)["cache_magic"] == 0

    emu_fsaf = emu_f.clone_warm_reset(rststs=0x20)
    emu_fsaf.boot_to_main_loop()
    assert emu_fsaf.read_safety_mailbox()["safe_mode"] == 1
    _, mm_t8, _ = _render_frame0_and_check(emu_fsaf, 0x08E00004, len(gif_bytes), ref_565[0])
    assert mm_t8 == 0 and emu_fsaf.read_p6_telemetry()["p6_pdma_xfers"] == 0 and emu_fsaf.read_p7_telemetry()["p7_oc64_frames"] == 0
    out["test8_hardfault_64mhz_restore_safemode"] = {"passed": True, "safe_mode": 1, "mm": 0, "fault_pc": f"0x{fault_pc_snap:08X}"}

    # TEST 9: 3x Bootloop -> Safe Mode + LDROM ISP Recovery Restoring Stock 48 MHz PCLK1
    emu_b = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, rststs_init=0x01)
    for exp in (1, 2, 3):
        emu_b.boot_to_main_loop()
        assert emu_b.read_safety_mailbox()["boot_fail_count"] == exp
        emu_b = emu_b.clone_warm_reset(rststs=0x20)
    emu_b.boot_to_main_loop()
    assert emu_b.read_safety_mailbox()["safe_mode"] == 1 and emu_b.wdt_enabled is False

    def _verify_ldrom(emu_t):
        pkt = b"\x5A\xA5\xFA\x00" + b"\x00" * 64
        emu_t.uc.mem_write(0x20000738, pkt)
        emu_t.uc.mem_write(0x20000335, b"\x00")
        emu_t.uc.mem_write(0x2000032C, b"\x01")
        emu_t.ldrom_boot_requested = False
        emu_t.wdt_enabled_at_ldrom_entry = None
        emu_t.uc.emu_start(0x06E4C | 1, 0x06E50, timeout=0, count=100_000)
        assert emu_t.ldrom_boot_requested and emu_t.wdt_enabled_at_ldrom_entry is False
        assert (emu_t.pdma_chctl & 1) == 0 and (emu_t.spi2_pdmactl & 1) == 0
        assert (emu_t.clksel2 & 0x0C00) == 0x0800 and emu_t.spi2_clkdiv == 1 and ((emu_t.spi2_ctl >> 8) & 0x1F) == 8

    emu_n = K360Emulator(patched_fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, simulate_spi2_fifo=True, spi2_insns_per_byte=SPI2_INSNS_PER_BYTE, dynamic_spi2_clock=True)
    emu_n.boot_to_main_loop()
    assert _step_mainloop_hook(emu_n) == 0x06E50
    _load_flash_blob(emu_n, 0x00400000, struct.pack("<I", len(opaque_gif)) + opaque_gif)
    emu_n.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    emu_n.call_thumb(0x080E0, r0=0x08400004, r1=len(opaque_gif), r2=1)
    emu_n.uc.mem_write(0x200000BC, struct.pack("<I", 1))
    emu_n.call_thumb(0x080E0, r0=0x08400004, r1=len(opaque_gif), r2=1)
    assert (emu_n.clksel2 & 0x0C00) == 0x0400 and emu_n.spi2_clkdiv == 3  # Left on PLL/4=48MHz post-frame
    _verify_ldrom(emu_n)
    _verify_ldrom(emu_psaf)
    out["test9_bootloop_and_ldrom_recovery"] = {"passed": True, "normal_from_pll": True, "safe": True}
    return out


def _dispatch(job):
    name, arg = job
    if name == "group_a":
        return (name, _group_a_boot_and_pet())
    if name == "group_c":
        return (name, _group_c_synthetic_edge_and_lzw_stress())
    if name == "group_d":
        return (name, _group_d_10mb_and_safety())
    if name.startswith("bench_"):
        return (name, _single_frame_bench(*arg))
    raise ValueError(name)


def run_all_tests():
    t0 = time.time()
    gif_64c = _make_opaque_test_gif(colors=64, high_entropy=False, frames=2, seed=42)
    gif_256c = _make_opaque_test_gif(colors=256, high_entropy=True, frames=2, seed=42)

    jobs = [
        ("group_a", None),
        ("group_c", None),
        ("group_d", None),
        ("bench_64_stk", (gif_64c, "64c_anime", "stock", 0, False, False, False)),
        ("bench_64_p6", (gif_64c, "64c_anime", "p6", 0, True, False, False)),
        ("bench_64_p7", (gif_64c, "64c_anime", "p7", 0, True, True, False)),
        ("bench_64_p7_susp", (gif_64c, "64c_anime", "p7", 0, True, True, True)),
        ("bench_64_p7_cpu", (gif_64c, "64c_anime", "p7", 0, False, False, False)),
        ("bench_256_stk", (gif_256c, "256c_dither", "stock", 0, False, False, False)),
        ("bench_256_p6", (gif_256c, "256c_dither", "p6", 0, True, False, False)),
        ("bench_256_p7", (gif_256c, "256c_dither", "p7", 0, True, True, False)),
        ("bench_256_p7_susp", (gif_256c, "256c_dither", "p7", 0, True, True, True)),
        ("bench_256_p7_cpu", (gif_256c, "256c_dither", "p7", 0, False, False, False)),
    ]

    ctx = multiprocessing.get_context("fork")
    with concurrent.futures.ProcessPoolExecutor(max_workers=4, mp_context=ctx) as pool:
        res = dict(pool.map(_dispatch, jobs))

    for tag, stk_k, p6_k, p7_k, susp_k, cpu_k in [
        ("64c_anime", "bench_64_stk", "bench_64_p6", "bench_64_p7", "bench_64_p7_susp", "bench_64_p7_cpu"),
        ("256c_dither", "bench_256_stk", "bench_256_p6", "bench_256_p7", "bench_256_p7_susp", "bench_256_p7_cpu"),
    ]:
        stk = res[stk_k]
        p6 = res[p6_k]
        p7 = res[p7_k]
        p7s = res[susp_k]
        p7c = res[cpu_k]
        for cand in (p6, p7, p7s, p7c):
            assert cand["fb_sha"] == stk["fb_sha"], f"{tag} SHA mismatch!"
        for cand in (p7, p7s, p7c):
            assert cand["set_window"] == 1
            assert cand["spi2_bytes"] == 153614
            assert cand["p7"]["p7_oc64_frames"] == 1
            assert cand["spi2_16bit_words"] == 76800
            assert cand["oc64_bytes"] == 153600
            assert cand["spi2_max_hz_seen"] == 64_000_000
            assert cand["end_clkdiv"] == 3 and cand["end_dwidth"] == 8 and cand["end_clksel2_spi2sel"] == 1
            assert cand["p7"]["p7_spi2_last_clkdiv"] == 3
        assert p7["est_ms_192mhz"] <= 20.0, f"{tag} P7 0-gap exceeded 20.0ms: {p7['est_ms_192mhz']}"
        assert p7s["est_ms_192mhz"] <= 21.0, f"{tag} P7+SUSPITV exceeded 21.0ms: {p7s['est_ms_192mhz']}"

    elapsed = round(time.time() - t0, 2)
    ga = res["group_a"]
    gc = res["group_c"]
    gd = res["group_d"]
    t2 = ga["test2_pet_v3_20frame_golden"]

    print(f"[PASS] Test 1: Cold Boot + Splash Dual-Gate (mm=0, pdma={ga['test1_cold_boot_dual_gate']['splash_p6_pdma_xfers']}, oc64={ga['test1_cold_boot_dual_gate']['splash_p7_oc64_frames']})")
    print(f"[PASS] Test 2: Pet v3 20F Turbo LZW (mm=0, win={t2['avg_set_window']}, insns={t2['avg_insns']:,.0f}, ~{t2['avg_est_ms_192mhz']}ms)")
    print(
        f"[PASS] Test 3A (64c Opaque): Stock {res['bench_64_stk']['est_ms_192mhz']}ms -> "
        f"P6 {res['bench_64_p6']['est_ms_192mhz']}ms ({res['bench_64_p6']['est_fps_max']} fps) -> "
        f"P7 64MHz {res['bench_64_p7']['est_ms_192mhz']}ms ({res['bench_64_p7']['est_fps_max']} fps, "
        f"+SUSPITV {res['bench_64_p7_susp']['est_ms_192mhz']}ms/{res['bench_64_p7_susp']['est_fps_max']} fps, "
        f"CPU-only {res['bench_64_p7_cpu']['est_ms_192mhz']}ms), win=1, spi2=153,614B"
    )
    print(
        f"[PASS] Test 3B (256c Dither): Stock {res['bench_256_stk']['est_ms_192mhz']}ms -> "
        f"P6 {res['bench_256_p6']['est_ms_192mhz']}ms ({res['bench_256_p6']['est_fps_max']} fps) -> "
        f"P7 64MHz {res['bench_256_p7']['est_ms_192mhz']}ms ({res['bench_256_p7']['est_fps_max']} fps, "
        f"+SUSPITV {res['bench_256_p7_susp']['est_ms_192mhz']}ms/{res['bench_256_p7_susp']['est_fps_max']} fps, "
        f"CPU-only {res['bench_256_p7_cpu']['est_ms_192mhz']}ms), win=1, spi2=153,614B"
    )
    print(f"[PASS] Test 4: Edge Cases + 4096-12bit LZW + Early-EOI/Truncated Restore ({gc})")
    print(f"[PASS] Test 5: 10 MB Slot + Erase Bounds/WDT ({gd['test5_10mb_slot_and_erase_safety']})")
    print(f"[PASS] Test 6: Mid-64MHz PDMA Stall (PC={gd['test6_pdma_64mhz_stall_wdt_safemode']['hang_pc']}) -> WDT -> Safe Mode")
    print(f"[PASS] Test 7: Mid-64MHz SPI2 Freeze -> WDT -> Safe Mode")
    print(f"[PASS] Test 8: HardFault Mid-64MHz-16bit Burst -> PDMA Disarmed + Stock 48MHz Restored -> Safe Mode")
    print(f"[PASS] Test 9: 3x Bootloop + LDROM ISP Recovery from PLL")

    report = {
        "elapsed_sec": elapsed,
        "workers": 4,
        "base_spi2_insns_per_byte": SPI2_INSNS_PER_BYTE,
        "all_passed": True,
        "tests": {
            "test1_cold_boot_dual_gate": ga["test1_cold_boot_dual_gate"],
            "test2_pet_v3_20frame_golden": t2,
            "test3a_64c_opaque": {
                "stock": res["bench_64_stk"],
                "p6_48mhz": res["bench_64_p6"],
                "p7_64mhz_ideal": res["bench_64_p7"],
                "p7_64mhz_suspitv": res["bench_64_p7_susp"],
                "p7_cpu_only": res["bench_64_p7_cpu"],
            },
            "test3b_256c_dither_opaque": {
                "stock": res["bench_256_stk"],
                "p6_48mhz": res["bench_256_p6"],
                "p7_64mhz_ideal": res["bench_256_p7"],
                "p7_64mhz_suspitv": res["bench_256_p7_susp"],
                "p7_cpu_only": res["bench_256_p7_cpu"],
            },
            "test4_synthetic_edge_and_lzw": gc,
            "test5_10mb_slot_and_erase_safety": gd["test5_10mb_slot_and_erase_safety"],
            "test6_pdma_64mhz_stall_wdt_safemode": gd["test6_pdma_64mhz_stall_wdt_safemode"],
            "test7_spi2_freeze_wdt_safemode": gd["test7_spi2_freeze_wdt_safemode"],
            "test8_hardfault_64mhz_restore_safemode": gd["test8_hardfault_64mhz_restore_safemode"],
            "test9_bootloop_and_ldrom_recovery": gd["test9_bootloop_and_ldrom_recovery"],
        },
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nALL 9 PHASE 7 TESTS (4-CORE PARALLEL) PASSED in {elapsed:.2f}s -> saved {REPORT_PATH}")


if __name__ == "__main__":
    run_all_tests()
