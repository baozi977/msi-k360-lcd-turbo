#!/usr/bin/env python3
"""CLI Video Encoder for MSI K360 LCD (Phase 8):
- Generates adaptive 128-256c sub-rect opaque GIF (100% 64 MHz 16-bit PDMA + O(1) index, <= 10 MB)
- Generates Phase 8 exclusive true-60 FPS K360S v1 RLE_PAL8 dirty-rect delta stream (<= 10 MB)
"""

import argparse
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import numpy as np
from PIL import Image

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import k360_upload_gif as k360
import k360s_codec as k360s


def find_ffmpeg():
    exe = shutil.which("ffmpeg")
    if exe and os.path.isfile(exe):
        return exe
    cand = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Links\ffmpeg.exe")
    if os.path.isfile(cand):
        return cand
    raise RuntimeError("ffmpeg not found in PATH or WinGet links")


def _encode_single_subrect_lzw(sub_rgb: np.ndarray, colors: int):
    im = Image.fromarray(sub_rgb, mode="RGB")
    q = im.quantize(colors=colors, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
    bio = io.BytesIO()
    q.save(bio, format="GIF", interlace=False, optimize=False)
    sb = bio.getvalue()

    packed_g = sb[10]
    gct_sz = (3 << ((packed_g & 7) + 1)) if (packed_g & 0x80) else 0
    gct_bytes = sb[13 : 13 + gct_sz]
    pos = 13 + gct_sz
    while pos < len(sb):
        b = sb[pos]
        pos += 1
        if b == 0x21:
            pos += 1
            while pos < len(sb):
                s = sb[pos]
                pos += 1
                if s == 0:
                    break
                pos += s
        elif b == 0x2C:
            img_packed = sb[pos + 8]
            lzw_start = pos + 9
            if img_packed & 0x80:
                lct_sz = 3 << ((img_packed & 7) + 1)
                lct_bytes = sb[lzw_start : lzw_start + lct_sz]
                lzw_start += lct_sz
                lct_bits = img_packed & 7
            else:
                lct_bytes = gct_bytes
                lct_bits = packed_g & 7
            p2 = lzw_start + 1
            while p2 < len(sb):
                s = sb[p2]
                p2 += 1
                if s == 0:
                    break
                p2 += s
            return lct_bits, lct_bytes, sb[lzw_start:p2]
    raise RuntimeError("Failed to parse Pillow single-frame GIF")


def _pack_gif_frame(x0, y0, rw, rh, delay_cs, lct_bits, lct_bytes, lzw_data):
    gce = struct.pack("<BBBBHBB", 0x21, 0xF9, 4, 0x04, delay_cs, 0, 0)
    desc = struct.pack("<BHHHHB", 0x2C, x0, y0, rw, rh, 0x80 | lct_bits)
    return gce + desc + lct_bytes + lzw_data


def build_adaptive_subrect_opaque_gif(rgb_arrays, delay_cs=4, tol=1, budget_bytes=10_420_000):
    h, w, _ = rgb_arrays[0].shape
    header = (
        b"GIF89a"
        + struct.pack("<HHBBB", w, h, 0x80, 0, 0)
        + (b"\x00" * 6)
        + b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00"
    )
    trailer = b"\x3B"

    prev_565 = None
    frame_items = []
    areas = []

    for fi, rgb in enumerate(rgb_arrays):
        cur_565 = k360s.rgb_array_to_rgb565(rgb)
        if fi == 0 or prev_565 is None:
            x0, y0, x1, y1 = 0, 0, w, h
        else:
            p = prev_565.astype(np.int16)
            c = cur_565.astype(np.int16)
            diff = (
                (np.abs(((p >> 11) & 31) - ((c >> 11) & 31)) > tol)
                | (np.abs(((p >> 5) & 63) - ((c >> 5) & 63)) > tol)
                | (np.abs((p & 31) - (c & 31)) > tol)
            )
            ys, xs = np.nonzero(diff)
            if ys.size == 0:
                x0, y0, x1, y1 = 0, 0, 1, 1
            else:
                x0, x1 = int(xs.min()), int(xs.max()) + 1
                y0, y1 = int(ys.min()), int(ys.max()) + 1

        rw, rh = x1 - x0, y1 - y0
        areas.append(rw * rh)
        sub_rgb = rgb[y0:y1, x0:x1]
        sub_565 = cur_565[y0:y1, x0:x1]
        uniq_565 = int(np.unique(sub_565).size)

        if prev_565 is None:
            prev_565 = cur_565.copy()
        else:
            prev_565[y0:y1, x0:x1] = sub_565

        b128_bits, b128_lct, b128_lzw = _encode_single_subrect_lzw(sub_rgb, 128)
        f128 = _pack_gif_frame(x0, y0, rw, rh, delay_cs, b128_bits, b128_lct, b128_lzw)
        if uniq_565 > 128:
            b256_bits, b256_lct, b256_lzw = _encode_single_subrect_lzw(sub_rgb, 256)
            f256 = _pack_gif_frame(x0, y0, rw, rh, delay_cs, b256_bits, b256_lct, b256_lzw)
        else:
            f256 = f128

        priority = uniq_565 + (10000 if (rw * rh) > (w * h * 0.75) else 0)
        frame_items.append({"priority": priority, "f128": f128, "f256": f256, "use_256": False})

    total_sz = len(header) + len(trailer) + sum(len(it["f128"]) for it in frame_items)
    if total_sz > budget_bytes:
        raise ValueError(f"Base 128c GIF ({total_sz:,} B) exceeds budget ({budget_bytes:,} B); lower --fps or trim duration.")

    candidates = [it for it in frame_items if it["f256"] is not it["f128"]]
    candidates.sort(key=lambda x: x["priority"], reverse=True)
    upgraded_256 = 0
    for it in candidates:
        delta_sz = len(it["f256"]) - len(it["f128"])
        if total_sz + delta_sz <= budget_bytes:
            it["use_256"] = True
            total_sz += delta_sz
            upgraded_256 += 1

    blob = header + b"".join(it["f256"] if it["use_256"] else it["f128"] for it in frame_items) + trailer
    avg_area_pct = round(sum(areas) / (len(areas) * w * h) * 100.0, 1)
    return blob, {"frames": len(frame_items), "size": len(blob), "avg_area_pct": avg_area_pct, "frames_256c": upgraded_256}


def main():
    ap = argparse.ArgumentParser(description="Encode video into Phase 8 K360 opaque sub-rect GIF and/or 60 FPS K360S")
    ap.add_argument("--input", required=True, help="Input video file path")
    ap.add_argument("--out-dir", default="output", help="Output directory")
    ap.add_argument("--mode", choices=["gif", "k360s", "both"], default="both")
    ap.add_argument("--orientation", choices=["portrait", "landscape"], default="portrait")
    ap.add_argument("--crop", default="", help="Optional ffmpeg crop filter (e.g. crop=1620:2160:270:0)")
    ap.add_argument("--gif-fps", type=int, default=25, help="GIF framerate (default 25 -> 40ms/frame)")
    ap.add_argument("--k360s-fps", type=int, default=60, help="K360S framerate (default 60 -> 16/17ms)")
    ap.add_argument("--k360s-max-sec", type=float, default=16.0, help="Max duration to probe for K360S")
    ap.add_argument("--tol", type=int, default=1, help="RGB565 dirty-rect noise tolerance (0..3)")
    ap.add_argument("--budget-mb", type=float, default=9.94, help="Max file size target in MiB (<= 10.00)")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    ff = find_ffmpeg()
    w, h = (240, 320) if args.orientation == "portrait" else (320, 240)
    budget = min(k360.MAX_CUSTOM_BYTES_P5, int(args.budget_mb * 1048576))
    stem = os.path.splitext(os.path.basename(args.input))[0]
    crop_part = f"{args.crop}," if args.crop else f"scale={w}:{h}:force_original_aspect_ratio=increase:flags=lanczos,crop={w}:{h},"
    vf_base = f"{crop_part}scale={w}:{h}:flags=lanczos,hqdn3d=1.5:1.5:4:4"

    with tempfile.TemporaryDirectory(prefix="k360_enc_") as td:
        if args.mode in ("gif", "both"):
            t0 = time.time()
            d_gif = os.path.join(td, "gif")
            os.makedirs(d_gif)
            subprocess.run([ff, "-y", "-v", "error", "-i", args.input, "-vf", f"fps={args.gif_fps},{vf_base}", os.path.join(d_gif, "f_%04d.png")], check=True)
            fns = sorted(os.listdir(d_gif))[:1024]
            arrs = [np.asarray(Image.open(os.path.join(d_gif, fn)).convert("RGB"), dtype=np.uint8) for fn in fns]
            delay_cs = max(2, int(round(100.0 / args.gif_fps)))
            gb, gst = build_adaptive_subrect_opaque_gif(arrs, delay_cs=delay_cs, tol=args.tol, budget_bytes=budget)
            out_gif = os.path.join(args.out_dir, f"{stem}_k360_{args.gif_fps}fps_hq.gif")
            with open(out_gif, "wb") as f:
                f.write(gb)
            aud = k360.audit_media_bytes(gb)
            print(f"[GIF OK {time.time()-t0:.1f}s] {out_gif}: {len(gb):,} B ({len(gb)/1048576:.2f} MiB), Sum16=0x{aud['sum16']:04X}, frames={aud['frames']}, area={gst['avg_area_pct']}%, 256c={gst['frames_256c']}")

        if args.mode in ("k360s", "both"):
            t1 = time.time()
            d_k = os.path.join(td, "k360s")
            os.makedirs(d_k)
            subprocess.run([ff, "-y", "-v", "error", "-t", str(args.k360s_max_sec), "-i", args.input, "-vf", f"fps={args.k360s_fps},{vf_base}", os.path.join(d_k, "f_%04d.png")], check=True)
            fns = sorted(os.listdir(d_k))
            arrs = [np.asarray(Image.open(os.path.join(d_k, fn)).convert("RGB"), dtype=np.uint8) for fn in fns]
            chosen = None
            for secs in range(max(1, len(arrs) // args.k360s_fps), 0, -1):
                nf = secs * args.k360s_fps
                if args.k360s_fps == 60:
                    delays = [16 if (i % 3 == 0) else 17 for i in range(nf)]
                else:
                    delays = [max(1, int(round(1000.0 / args.k360s_fps))) for _ in range(nf)]
                kb, kst = k360s.encode_k360s(arrs[:nf], delays, pixel_mode="pal8", delta=True, tol=args.tol, use_64mhz=True, colors=256, dither="none")
                if len(kb) <= budget:
                    chosen = (secs, kb, kst)
                    break
            assert chosen is not None, "Could not fit even 1s of K360S under budget"
            secs, kb, kst = chosen
            out_k = os.path.join(args.out_dir, f"{stem}_k360_p8_{secs}s_{args.k360s_fps}fps.k360s")
            with open(out_k, "wb") as f:
                f.write(kb)
            kaud = k360s.audit_k360s_bytes(kb)
            print(f"[K360S OK {time.time()-t1:.1f}s] {out_k}: {secs}s ({kaud['frames']}f @ {args.k360s_fps}fps), {len(kb):,} B ({len(kb)/1048576:.2f} MiB), Sum16=0x{kaud['sum16']:04X}, dirty={kaud['avg_dirty_pct']}%")


if __name__ == "__main__":
    main()
