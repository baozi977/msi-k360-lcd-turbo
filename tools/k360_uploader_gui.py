#!/usr/bin/env python3
"""Standalone Desktop GUI Uploader & Media Optimizer for MSI MEG CoreLiquid K360 LCD.

Zero-third-party-GUI dependencies:
- Uses local loopback ThreadingHTTPServer (127.0.0.1) + Microsoft Edge / Chrome `--app` window
- Uses Pillow (+ local ffmpeg if available) to crop, quantize, preview, and optimize GIF/Image/Video
- Reuses native HID (MI_01) + WinUSB Bulk (MI_00 EP 0x04/0x83) engine from k360_upload_gif.py
"""

import argparse
import ctypes
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser

def get_bundle_root():
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


BUNDLE_ROOT = get_bundle_root()
SCRIPT_DIR = os.path.join(BUNDLE_ROOT, "tools")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from PIL import Image, ImageSequence  # noqa: E402

import k360_upload_gif as k360  # noqa: E402
import k360s_codec as k360s  # noqa: E402

IMAGE_EXTS = {".gif", ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".k360s"}
VIDEO_EXTS = {".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v", ".wmv"}

CKS_LABELS = {
    0x9824: "Phase 8 (TMR1精准时钟 + K360S 60FPS真彩差分 + 10 MB)",
    0x9631: "Phase 7 (64 MHz 16-bit PDMA + O3 LZW + 10 MB)",
    0x8660: "Phase 6 (PDMA + 极速 LZW + 10 MB)",
    0x7A51: "Phase 5 (10 MB + 行合批)",
    0x8DFF: "Phase 4 (1 MB + 1024帧索引)",
    0xC7C6: "Phase 3 (1 MB + FIFO提速)",
    0x39B1: "Phase 2 (1 MB + 安全核)",
    0xFBC9: "原厂固件 (1 MB 上限)",
}


def find_ffmpeg():
    if getattr(sys, "frozen", False):
        beside = os.path.join(os.path.dirname(sys.executable), "ffmpeg.exe")
        if os.path.isfile(beside):
            return beside
    exe = shutil.which("ffmpeg")
    if exe and os.path.isfile(exe):
        return exe
    winget_link = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Links\ffmpeg.exe")
    if os.path.isfile(winget_link):
        return winget_link
    return None


def find_ffprobe(ffmpeg_exe):
    exe = shutil.which("ffprobe")
    if exe and os.path.isfile(exe):
        return exe
    if ffmpeg_exe:
        cand = os.path.join(os.path.dirname(ffmpeg_exe), "ffprobe.exe")
        if os.path.isfile(cand):
            return cand
    return None


def find_app_browser():
    candidates = [
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Google\Chrome\Application\chrome.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Google\Chrome\Application\chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def probe_video_metadata(src_path, ffmpeg_exe):
    ffprobe_exe = find_ffprobe(ffmpeg_exe)
    w, h, dur, fps = 0, 0, 0.0, 0.0
    if ffprobe_exe:
        cmd = [
            ffprobe_exe,
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=width,height,r_frame_rate,duration:format=duration",
            "-of",
            "json",
            src_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout)
            streams = data.get("streams") or []
            if streams:
                st = streams[0]
                w = int(st.get("width") or 0)
                h = int(st.get("height") or 0)
                rfr = st.get("r_frame_rate", "0/1")
                if "/" in str(rfr):
                    a, b = rfr.split("/", 1)
                    if float(b) > 0:
                        fps = round(float(a) / float(b), 2)
                d_s = st.get("duration") or (data.get("format") or {}).get("duration") or 0
                dur = round(float(d_s), 2)
    if (w == 0 or dur == 0.0) and ffmpeg_exe:
        res = subprocess.run([ffmpeg_exe, "-i", src_path], capture_output=True, text=True, timeout=15)
        txt = res.stderr or ""
        m_dim = re.search(r"Video:.*?,\s*(\d{2,5})x(\d{2,5})", txt)
        if m_dim:
            w, h = int(m_dim.group(1)), int(m_dim.group(2))
        m_dur = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", txt)
        if m_dur:
            dur = round(int(m_dur.group(1)) * 3600 + int(m_dur.group(2)) * 60 + float(m_dur.group(3)), 2)
        m_fps = re.search(r"(\d+(?:\.\d+)?)\s*fps", txt)
        if m_fps and fps == 0.0:
            fps = float(m_fps.group(1))
    return {"width": w, "height": h, "duration_sec": dur, "fps": fps}


def inspect_source_file(src_path, display_name, ffmpeg_exe):
    ext = os.path.splitext(display_name)[1].lower()
    sz = os.path.getsize(src_path)
    info = {
        "filename": display_name,
        "ext": ext,
        "size": sz,
        "is_video": ext in VIDEO_EXTS,
        "is_k360s": ext == ".k360s",
        "supports_raw": ext in {".gif", ".bmp", ".k360s"},
        "kind": ext.lstrip(".").upper() or "FILE",
        "width": 0,
        "height": 0,
        "frames": 1,
        "duration_sec": 0.0,
        "avg_delay_ms": 100.0,
        "has_transparency": False,
        "preview_mime": "image/png",
    }
    if ext in VIDEO_EXTS:
        if not ffmpeg_exe:
            raise RuntimeError("未检测到 ffmpeg.exe，无法导入视频文件。")
        vmeta = probe_video_metadata(src_path, ffmpeg_exe)
        info.update(vmeta)
        info["frames"] = max(1, int(round((vmeta["duration_sec"] or 1.0) * (vmeta["fps"] or 15.0))))
        info["kind"] = f"VIDEO ({ext.lstrip('.').upper()})"
        info["preview_mime"] = "video/mp4" if ext in {".mp4", ".m4v"} else ("video/webm" if ext == ".webm" else "image/png")
        return info

    if ext == ".k360s":
        with open(src_path, "rb") as f:
            raw = f.read()
        a = k360s.audit_k360s_bytes(raw)
        n_f = a["frames"]
        avg_d = a["avg_delay_ms"]
        info.update(
            {
                "kind": "K360S",
                "width": a["width"],
                "height": a["height"],
                "frames": n_f,
                "sum16": a["sum16"],
                "avg_delay_ms": avg_d,
                "duration_sec": round((n_f * avg_d) / 1000.0, 2) if n_f > 1 else 0.0,
                "avg_dirty_pct": a.get("avg_dirty_pct", 100.0),
                "use_64mhz": a.get("use_64mhz", True),
                "preview_mime": "image/gif",
            }
        )
        return info

    if ext in {".gif", ".bmp"}:
        with open(src_path, "rb") as f:
            raw = f.read()
        try:
            a = k360.audit_media_bytes(raw)
            info["sum16"] = a["sum16"]
            info["has_transparency"] = a.get("has_transparency", False)
            if "avg_delay_ms" in a:
                info["avg_delay_ms"] = a["avg_delay_ms"]
            if "frames" in a:
                info["frames"] = a["frames"]
        except Exception:
            pass

    with Image.open(src_path) as im:
        n_frames = getattr(im, "n_frames", 1)
        w, h = im.size
        delays = []
        for idx in range(min(n_frames, 1200)):
            im.seek(idx)
            d = im.info.get("duration")
            if d:
                delays.append(int(d))
        avg_d = (sum(delays) / len(delays)) if delays else 100.0
        info.update(
            {
                "width": w,
                "height": h,
                "frames": n_frames,
                "avg_delay_ms": round(avg_d, 1),
                "duration_sec": round((n_frames * avg_d) / 1000.0, 2) if n_frames > 1 else 0.0,
                "preview_mime": {
                    ".gif": "image/gif",
                    ".png": "image/png",
                    ".jpg": "image/jpeg",
                    ".jpeg": "image/jpeg",
                    ".webp": "image/webp",
                    ".bmp": "image/bmp",
                }.get(ext, "application/octet-stream"),
            }
        )
    return info


def _transform_frame(rgb_img, target_w, target_h, fit_mode, zoom, offset_x, offset_y):
    sw, sh = rgb_img.size
    if fit_mode == "stretch":
        return rgb_img.resize((target_w, target_h), Image.Resampling.LANCZOS)
    if fit_mode == "fit":
        scale = min(target_w / sw, target_h / sh)
        nw = max(1, int(round(sw * scale)))
        nh = max(1, int(round(sh * scale)))
        resized = rgb_img.resize((nw, nh), Image.Resampling.LANCZOS)
        canvas = Image.new("RGB", (target_w, target_h), (0, 0, 0))
        canvas.paste(resized, ((target_w - nw) // 2, (target_h - nh) // 2))
        return canvas

    # Cover (aspect fill + zoom + pan)
    zoom = max(1.0, min(2.5, float(zoom)))
    base_scale = max(target_w / sw, target_h / sh) * zoom
    nw = max(target_w, int(round(sw * base_scale)))
    nh = max(target_h, int(round(sh * base_scale)))
    resized = rgb_img.resize((nw, nh), Image.Resampling.LANCZOS)
    dx = max(0, nw - target_w)
    dy = max(0, nh - target_h)
    ox = max(-100.0, min(100.0, float(offset_x)))
    oy = max(-100.0, min(100.0, float(offset_y)))
    cx = int(round(dx * (ox + 100.0) / 200.0))
    cy = int(round(dy * (oy + 100.0) / 200.0))
    cx = max(0, min(dx, cx))
    cy = max(0, min(dy, cy))
    return resized.crop((cx, cy, cx + target_w, cy + target_h))


def _quantize_frame(rgb_img, colors, dither_mode):
    c = int(colors)
    c = max(2, min(256, c))
    if dither_mode == "floyd":
        return rgb_img.quantize(colors=c, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG)
    return rgb_img.quantize(colors=c, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)


def _build_preview_gif_from_rgb(rgb_frames, durations, max_preview_frames=100):
    """Build a lightweight browser-renderable preview GIF from RGB PIL Images."""
    n = len(rgb_frames)
    if n == 0:
        return b"", "image/gif"
    step = max(1, (n + max_preview_frames - 1) // max_preview_frames)
    sel_frames = []
    sel_durs = []
    for idx in range(0, n, step):
        sel_frames.append(rgb_frames[idx].quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE))
        sel_durs.append(max(20, int(round(durations[idx] * step))))
    bio = io.BytesIO()
    if len(sel_frames) == 1:
        sel_frames[0].save(bio, format="GIF", save_all=True, loop=0, duration=sel_durs[0], disposal=1, optimize=False, interlace=False)
    else:
        sel_frames[0].save(
            bio,
            format="GIF",
            save_all=True,
            append_images=sel_frames[1:],
            duration=sel_durs,
            loop=0,
            disposal=1,
            optimize=False,
            interlace=False,
        )
    return bio.getvalue(), "image/gif"


def _build_preview_gif_from_k360s(raw_bytes, max_preview_frames=80):
    hdr, fbs, descs = k360s.decode_k360s_reference(raw_bytes)
    w, h = hdr["width"], hdr["height"]
    import numpy as np
    rgb_imgs = []
    durs = []
    step = max(1, (len(fbs) + max_preview_frames - 1) // max_preview_frames)
    for idx in range(0, len(fbs), step):
        arr565 = np.array(fbs[idx], dtype=np.uint16).reshape(h, w)
        rgb888 = k360s.rgb565_to_rgb888_array(arr565)
        rgb_imgs.append(Image.fromarray(rgb888, mode="RGB"))
        durs.append(max(20, int(round(descs[idx]["delay_ms"] * step))))
    return _build_preview_gif_from_rgb(rgb_imgs, durs, max_preview_frames=max_preview_frames)


def render_k360_payload(src_path, source_info, opts, ffmpeg_exe):
    mode = opts.get("mode", "optimize")
    if mode == "raw":
        if not source_info.get("supports_raw"):
            raise ValueError("仅 .gif / .bmp / .k360s 文件支持原样直传，视频与其它图片请使用「K360S 极速差分流」或「标准优化 GIF」。")
        with open(src_path, "rb") as f:
            raw = f.read()
        info = k360.audit_media_bytes(raw)
        if raw[:4] == b"K360":
            prev_bytes, prev_mime = _build_preview_gif_from_k360s(raw)
        else:
            prev_bytes = raw
            prev_mime = "image/bmp" if raw[:2] == b"BM" else "image/gif"
        return raw, _enrich_output_info(info, mode="raw"), prev_bytes, prev_mime

    if source_info.get("is_k360s"):
        raise ValueError(".k360s 文件已是编译好的极速流格式，请切换到「原样直传」上传。")

    is_k360s = (mode == "k360s")
    orientation = opts.get("orientation", "portrait")
    target_w, target_h = (240, 320) if orientation == "portrait" else (320, 240)
    fit_mode = opts.get("fit_mode", "cover")
    zoom = float(opts.get("zoom", 1.0))
    offset_x = float(opts.get("offset_x", 0.0))
    offset_y = float(opts.get("offset_y", 0.0))
    colors = int(opts.get("colors", 256))
    dither_mode = opts.get("dither", "none")
    delay_mode = opts.get("delay_mode", "keep")
    if is_k360s:
        fixed_delay = max(16, min(500, int(round(float(opts.get("delay_ms", 40))))))
        max_frames = max(1, min(4096, int(opts.get("max_frames", 2048))))
    else:
        fixed_delay = max(20, min(500, int(round(float(opts.get("delay_ms", 120)) / 10.0) * 10)))
        max_frames = max(1, min(1024, int(opts.get("max_frames", 1024))))
    frame_step = max(1, min(10, int(opts.get("frame_step", 1))))

    frames_rgb = []
    frames_p = []
    durations = []

    if source_info.get("is_video"):
        if not ffmpeg_exe:
            raise RuntimeError("未找到 ffmpeg.exe，无法转码视频。")
        start_sec = max(0.0, float(opts.get("start_sec", 0.0)))
        duration_sec = max(0.3, min(30.0, float(opts.get("duration_sec", 5.0))))
        max_vfps = 60.0 if is_k360s else 50.0
        video_fps = max(5.0, min(max_vfps, float(opts.get("video_fps", 25.0 if is_k360s else 12.0))))
        if is_k360s:
            frame_delay = max(16, int(round(1000.0 / video_fps)))
        else:
            frame_delay = max(20, int(round((1000.0 / video_fps) / 10.0) * 10))

        with tempfile.TemporaryDirectory(prefix="k360_vid_") as vdir:
            vf = (
                f"fps={video_fps},"
                "scale=w='if(gt(iw,ih),min(640,iw),-2)':h='if(gt(iw,ih),-2,min(640,ih))':flags=lanczos"
            )
            cmd = [
                ffmpeg_exe,
                "-y",
                "-ss",
                f"{start_sec:.2f}",
                "-t",
                f"{duration_sec:.2f}",
                "-i",
                src_path,
                "-vf",
                vf,
                "-frames:v",
                str(min(max_frames, 1200 if is_k360s else 600)),
                os.path.join(vdir, "f_%04d.png"),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            if res.returncode != 0:
                raise RuntimeError(f"ffmpeg 解码失败: {(res.stderr or '')[-300:]}")
            pngs = sorted(fn for fn in os.listdir(vdir) if fn.endswith(".png"))
            if not pngs:
                raise RuntimeError("ffmpeg 未提取到视频帧，请检查截取时间点是否超出视频时长。")
            for fn in pngs[::frame_step][:max_frames]:
                with Image.open(os.path.join(vdir, fn)) as fim:
                    rgb = fim.convert("RGB")
                    tf = _transform_frame(rgb, target_w, target_h, fit_mode, zoom, offset_x, offset_y)
                    if is_k360s:
                        frames_rgb.append(tf)
                    else:
                        frames_p.append(_quantize_frame(tf, colors, dither_mode))
                    durations.append(fixed_delay if delay_mode == "fixed" else frame_delay)
    else:
        with Image.open(src_path) as im:
            n_src = getattr(im, "n_frames", 1)
            indices = list(range(0, n_src, frame_step))[:max_frames]
            for idx in indices:
                im.seek(idx)
                rgba = im.convert("RGBA")
                bg = Image.new("RGBA", rgba.size, (0, 0, 0, 255))
                rgb = Image.alpha_composite(bg, rgba).convert("RGB")
                tf = _transform_frame(rgb, target_w, target_h, fit_mode, zoom, offset_x, offset_y)
                if is_k360s:
                    frames_rgb.append(tf)
                else:
                    frames_p.append(_quantize_frame(tf, colors, dither_mode))
                if delay_mode == "fixed":
                    durations.append(fixed_delay)
                else:
                    src_d = im.info.get("duration") or 100
                    if is_k360s:
                        durations.append(max(16, int(round(float(src_d) * frame_step))))
                    else:
                        d_rounded = max(20, int(round(float(src_d) * frame_step / 10.0) * 10))
                        durations.append(d_rounded)

    if is_k360s:
        if not frames_rgb:
            raise RuntimeError("没有可用帧生成 K360S。")
        pixel_mode = opts.get("k360s_pixel", "pal8")
        delta = bool(opts.get("k360s_delta", True))
        tol = max(0, min(3, int(opts.get("k360s_tol", 1))))
        use_64mhz = bool(opts.get("k360s_64mhz", True))
        out_bytes, _stats = k360s.encode_k360s(
            frames_rgb,
            durations,
            pixel_mode=pixel_mode,
            delta=delta,
            tol=tol,
            use_64mhz=use_64mhz,
            colors=colors,
            dither=dither_mode,
        )
        info = k360s.audit_k360s_bytes(out_bytes)
        prev_bytes, prev_mime = _build_preview_gif_from_rgb(frames_rgb, durations)
        enriched = _enrich_output_info(info, mode="k360s", colors=(65536 if pixel_mode == "rgb565" else colors), dither=dither_mode)
        enriched["k360s_pixel"] = pixel_mode
        enriched["k360s_delta"] = delta
        enriched["k360s_tol"] = tol
        return out_bytes, enriched, prev_bytes, prev_mime

    if not frames_p:
        raise RuntimeError("没有可用帧生成 GIF。")

    bio = io.BytesIO()
    if len(frames_p) == 1:
        frames_p[0].save(
            bio,
            format="GIF",
            save_all=True,
            loop=0,
            duration=durations[0],
            disposal=1,
            optimize=False,
            interlace=False,
        )
    else:
        frames_p[0].save(
            bio,
            format="GIF",
            save_all=True,
            append_images=frames_p[1:],
            duration=durations,
            loop=0,
            disposal=1,
            optimize=False,
            interlace=False,
        )
    out_bytes = bio.getvalue()
    info = k360.audit_media_bytes(out_bytes)
    return out_bytes, _enrich_output_info(info, mode="optimize", colors=colors, dither=dither_mode), out_bytes, "image/gif"


def _enrich_output_info(info, mode="optimize", colors=None, dither=None):
    sz = info["size"]
    frames = info.get("frames", 1)
    w = info.get("width", 0)
    h = info.get("height", 0)
    fits_dims = (w == 240 and h == 320) or (w == 320 and h == 240)
    out = dict(info)
    out.pop("delays_ms", None)
    out.update(
        {
            "mode": mode,
            "colors": colors,
            "dither": dither,
            "fits_p5_10mb": sz <= k360.MAX_CUSTOM_BYTES_P5,
            "fits_legacy_1mb": sz <= k360.LEGACY_MAX_BYTES,
            "fits_p4_1024f": frames <= 1024,
            "fits_lcd_dims": fits_dims,
            "patch5_fast_eligible": (not info.get("has_transparency", False)) and fits_dims,
        }
    )
    return out


class AppState:
    def __init__(self):
        self.lock = threading.Lock()
        self.token = secrets.token_hex(24)
        self.temp_dir = tempfile.mkdtemp(prefix="k360_gui_")
        self.ffmpeg_exe = find_ffmpeg()

        self.source_path = None
        self.source_name = ""
        self.source_info = None
        self.output_bytes = None
        self.output_info = None
        self.preview_bytes = None
        self.preview_mime = "image/gif"
        self.output_name = "k360_custom.gif"
        self.output_version = 0

        self.fw_query = None
        self.custom_fw_path = None
        self.custom_fw_info = None
        self.upload_job = {
            "running": False,
            "stage": "idle",
            "pct": 0.0,
            "done_bytes": 0,
            "total_bytes": 0,
            "kbps": 0.0,
            "detail": "",
            "error": None,
            "success": False,
            "logs": [],
        }
        self.flash_job = {
            "running": False,
            "action": "",
            "target_label": "",
            "stage": "idle",
            "pct": 0.0,
            "detail": "",
            "error": None,
            "success": False,
            "logs": [],
        }
        self.cancel_event = threading.Event()
        self.ui_connected = False
        self.last_heartbeat = time.time()
        self.active_ops = 0
        self.shutdown_event = threading.Event()

    def begin_op(self):
        with self.lock:
            self.active_ops += 1
            self.last_heartbeat = time.time()

    def end_op(self):
        with self.lock:
            self.active_ops = max(0, self.active_ops - 1)
            self.last_heartbeat = time.time()

    def is_upload_running(self):
        with self.lock:
            return bool(self.upload_job["running"])

    def is_flash_running(self):
        with self.lock:
            return bool(self.flash_job["running"])

    def is_any_job_running(self):
        with self.lock:
            return bool(self.upload_job["running"] or self.flash_job["running"])

    def cleanup(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)


BUILTIN_FW_SPECS = [
    {
        "action": "flash-p8",
        "name": "Phase 8 旗舰版（强烈推荐）",
        "tag": "推荐",
        "rel_bin": os.path.join("build", "k360_p8_k360s_turbo.bin"),
        "rel_meta": os.path.join("build", "k360_p8_meta.json"),
        "desc": "修复原厂 TMR1 2× 加速 Bug + K360S 60 FPS 无 LZW 局部差分流 + 64 MHz 16-bit PDMA + 10 MB 分区 + WDT 安全核。",
    },
    {
        "action": "flash-p7",
        "name": "Phase 7 极速 GIF 版",
        "tag": "稳定",
        "rel_bin": os.path.join("build", "k360_p7_spi64_turbo.bin"),
        "rel_meta": os.path.join("build", "k360_p7_meta.json"),
        "desc": "64 MHz 16-bit PDMA 双缓冲 + -O3 LZW 加速 + 10 MB 自定义分区 + WDT 安全核。",
    },
    {
        "action": "flash-p6",
        "name": "Phase 6 48 MHz 均衡版",
        "tag": "保守",
        "rel_bin": os.path.join("build", "k360_p6_pdma_lzw.bin"),
        "rel_meta": os.path.join("build", "k360_p6_meta.json"),
        "desc": "原厂 48 MHz 总线频率 + 8-bit PDMA + 极速 LZW + 10 MB 自定义分区。",
    },
    {
        "action": "flash-p5",
        "name": "Phase 5 10 MB 基础版",
        "tag": "经典",
        "rel_bin": os.path.join("build", "k360_p5_final.bin"),
        "rel_meta": os.path.join("build", "k360_p5_meta.json"),
        "desc": "10 MB 分区扩容 + 行合批绘制 + 1024 帧 O(1) 索引 + WDT 安全核。",
    },
    {
        "action": "rollback-stock",
        "name": "原厂官方固件回退 (v0005)",
        "tag": "回退",
        "rel_bin": os.path.join("stock", "MS_B130_LCLCD_v0005_20210617_woCKS.bin"),
        "rel_meta": None,
        "expected_sha256": "eee6650d77f27488cdade01d162dfcb5d78e76505ff15bea7a3feb637d6ff9de",
        "expected_sum16": 0xFBC9,
        "desc": "一键恢复微星原厂未修改固件（1 MB 上限，CKS=0xFBC9），随时可退回出厂状态。",
    },
]


def get_firmware_catalog():
    items = []
    for spec in BUILTIN_FW_SPECS:
        bin_path = os.path.join(BUNDLE_ROOT, spec["rel_bin"])
        available = os.path.isfile(bin_path)
        size = 0
        sha256 = ""
        sum16_hex = "--"
        verified = False
        if available:
            raw = open(bin_path, "rb").read()
            size = len(raw)
            sha256 = hashlib.sha256(raw).hexdigest().lower()
            s16 = sum(raw) & 0xFFFF
            sum16_hex = f"0x{s16:04X}"
            if spec.get("rel_meta"):
                meta_path = os.path.join(BUNDLE_ROOT, spec["rel_meta"])
                if os.path.isfile(meta_path):
                    meta = json.load(open(meta_path, "r", encoding="utf-8"))
                    exp_sha = meta.get("audit", {}).get("sha256", "").lower()
                    exp_s16 = int(meta.get("audit", {}).get("sum16", "0x0"), 16)
                    verified = (sha256 == exp_sha and s16 == exp_s16)
            else:
                verified = (sha256 == spec.get("expected_sha256") and s16 == spec.get("expected_sum16"))
        items.append(
            {
                "action": spec["action"],
                "name": spec["name"],
                "tag": spec["tag"],
                "desc": spec["desc"],
                "available": available,
                "verified": verified,
                "size": size,
                "sum16": sum16_hex,
                "sha256": sha256,
            }
        )
    return items


def inspect_custom_fw_bytes(data: bytes, filename: str):
    sz = len(data)
    if sz < 65536 or sz > 524288:
        raise ValueError(f"固件体积 {sz:,} B 超出 M481 APROM 合法范围（64 KB ～ 512 KB）")
    vec_sp, vec_reset = struct.unpack_from("<II", data, 0)
    if vec_sp != 0x20011558 or vec_reset != 0x00000231:
        raise ValueError(
            f"不是合法的 K360 LCLCD 固件（向量表 SP=0x{vec_sp:08X} Reset=0x{vec_reset:08X}，应为 0x20011558 / 0x00000231）"
        )
    s16 = sum(data) & 0xFFFF
    sha = hashlib.sha256(data).hexdigest().lower()
    return {
        "filename": filename,
        "size": sz,
        "sum16": f"0x{s16:04X}",
        "sha256": sha,
        "vec_sp": f"0x{vec_sp:08X}",
        "vec_reset": f"0x{vec_reset:08X}",
        "known_label": CKS_LABELS.get(s16, "自定义 K360 M481 固件"),
    }


def _flash_stage_from_line(line: str):
    rules = [
        ("Pre-flight OK", 10.0, "预检 SHA-256 与校验和通过"),
        ("Stopping MSI_Center_Service", 15.0, "正在停止 MSI_Center_Service"),
        ("PRE-FLASH:", 20.0, "刷前设备状态确认正常"),
        ("Set_OLED_StartISPProcess", 30.0, "正在切换设备进入 LDROM ISP 模式"),
        ("Launching NuSDKFWTOOL", 40.0, "正在烧录 APROM 固件（切勿断电！）"),
        ("Update Success.", 60.0, "烧录完成，准备重启设备"),
        ("Waiting 5s for M481 APROM boot", 70.0, "等待 M481 APROM 冷启动"),
        ("POST-FLASH VERIFY PASSED", 80.0, "刷后版本与 CKS 校验通过"),
        ("35-second real-silicon WDT", 84.0, "正在进行 35 秒实机看门狗存活烤机"),
        ("35-SECOND WDT LIVENESS SOAK PASSED", 95.0, "35 秒实机烤机通过！"),
        ("Restarting MSI_Center_Service", 97.0, "正在恢复 MSI_Center_Service"),
        ("ALL OPERATIONS COMPLETED CLEANLY", 100.0, "刷写与全部校验成功完成！"),
    ]
    for pat, pct, detail in rules:
        if pat in line:
            return pct, detail
    return None, None


def query_live_fw_checksum():
    ps_script = os.path.join(SCRIPT_DIR, "k360_flash_p2.ps1")
    if not os.path.isfile(ps_script):
        return {"ok": False, "error": f"未找到 k360_flash_p2.ps1 ({ps_script})"}
    ps_x86 = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), r"SysWOW64\WindowsPowerShell\v1.0\powershell.exe")
    if not os.path.isfile(ps_x86):
        ps_x86 = "powershell"
    try:
        res = subprocess.run(
            [ps_x86, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_script, "-Action", "query"],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        txt = (res.stdout or "") + "\n" + (res.stderr or "")
        m = re.search(r"aprom=(\d+)\s+ldrom=(\d+).*CKS_ret=(\d+)\s+CKS=(0x[0-9A-Fa-f]+)", txt)
        if not m:
            return {"ok": False, "error": txt.strip() or f"exit={res.returncode}"}
        cks_int = int(m.group(4), 16)
        return {
            "ok": True,
            "aprom": int(m.group(1)),
            "ldrom": int(m.group(2)),
            "cks": f"0x{cks_int:04X}",
            "fw_label": CKS_LABELS.get(cks_int, f"自定义固件 (CKS=0x{cks_int:04X})"),
            "supports_10mb": cks_int in (0x7A51, 0x8660, 0x9631, 0x9824),
            "supports_k360s": cks_int in (0x9824,),
            "queried_at": time.strftime("%H:%M:%S"),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MSI K360 LCD Studio — 传屏 &amp; 刷机一体化工具</title>
<style>
  :root {
    --bg: #0b0e14;
    --panel: #131823;
    --panel2: #192130;
    --border: #273247;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --accent: #38bdf8;
    --accent2: #6366f1;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; height: 100%;
    background: var(--bg); color: var(--text);
    font-family: "Microsoft YaHei UI", "Segoe UI", system-ui, sans-serif;
    font-size: 13px; overflow: hidden;
  }
  .app {
    display: flex; flex-direction: column; height: 100vh;
  }
  .topbar {
    display: flex; align-items: center; justify-content: space-between;
    padding: 10px 18px; background: var(--panel); border-bottom: 1px solid var(--border);
    gap: 12px; flex-shrink: 0;
  }
  .brand {
    display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px;
  }
  .brand-badge {
    background: linear-gradient(135deg, #2563eb, #06b6d4);
    color: #fff; font-size: 11px; padding: 2px 8px; border-radius: 999px; font-weight: 600;
  }
  .pills {
    display: flex; flex-wrap: wrap; gap: 6px; align-items: center;
  }
  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 4px 10px; border-radius: 999px; font-size: 12px;
    background: var(--panel2); border: 1px solid var(--border); color: var(--muted);
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted); }
  .pill.ok { color: #dcfce7; border-color: rgba(34,197,94,.4); }
  .pill.ok .dot { background: var(--ok); box-shadow: 0 0 6px var(--ok); }
  .pill.warn { color: #fef3c7; border-color: rgba(245,158,11,.45); }
  .pill.warn .dot { background: var(--warn); }
  .pill.err { color: #fee2e2; border-color: rgba(239,68,68,.45); }
  .pill.err .dot { background: var(--err); }
  .top-actions { display: flex; gap: 8px; align-items: center; }

  button {
    border: 1px solid var(--border); background: var(--panel2); color: var(--text);
    padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 12.5px;
    transition: all .15s ease; font-family: inherit;
  }
  button:hover:not(:disabled) { border-color: var(--accent); background: #202a3d; }
  button:disabled { opacity: .45; cursor: not-allowed; }
  button.primary {
    background: linear-gradient(135deg, #2563eb, #0891b2);
    border-color: transparent; color: #fff; font-weight: 600;
  }
  button.primary:hover:not(:disabled) { filter: brightness(1.1); }
  button.warn-btn { border-color: rgba(245,158,11,.5); color: #fcd34d; }
  button.danger { border-color: rgba(239,68,68,.5); color: #fca5a5; }
  button.preset.active { border-color: var(--accent); background: rgba(56,189,248,.14); color: #7dd3fc; }

  .main {
    display: grid; grid-template-columns: 400px 1fr; flex: 1; min-height: 0;
  }
  .left-pane {
    padding: 16px; border-right: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 12px; background: #0f131c;
    overflow-y: auto;
  }
  .right-pane {
    padding: 16px 20px; overflow-y: auto; display: flex; flex-direction: column; gap: 14px;
  }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 13px 15px;
  }
  .card-title {
    font-size: 13px; font-weight: 700; margin-bottom: 10px;
    display: flex; align-items: center; justify-content: space-between;
  }

  .dropzone {
    border: 2px dashed var(--border); border-radius: 12px; padding: 12px;
    text-align: center; cursor: pointer; transition: .15s; background: rgba(25,33,48,.45);
  }
  .dropzone.dragover, .dropzone:hover { border-color: var(--accent); background: rgba(56,189,248,.08); }
  .dropzone strong { color: #bae6fd; }

  .preview-stage {
    display: flex; flex-direction: column; align-items: center; gap: 8px;
  }
  .bezel {
    position: relative; background: #040507; border: 3px solid #2b3446; border-radius: 18px;
    padding: 8px; box-shadow: 0 10px 26px rgba(0,0,0,.6), inset 0 0 0 1px rgba(255,255,255,.05);
    display: flex; align-items: center; justify-content: center;
  }
  .screen-box {
    position: relative; width: 240px; height: 320px; background: #000; overflow: hidden;
    border-radius: 6px; display: flex; align-items: center; justify-content: center;
  }
  .screen-box.landscape { width: 320px; height: 240px; }
  .screen-box img, .screen-box video {
    width: 100%; height: 100%; object-fit: contain; image-rendering: auto; display: block;
  }
  .circle-guide {
    position: absolute; inset: 0; pointer-events: none;
    background: radial-gradient(circle at center, transparent 67%, rgba(0,0,0,0.48) 68%);
    display: none;
  }
  .circle-guide::after {
    content: ""; position: absolute; left: 50%; top: 50%;
    width: 224px; height: 224px; transform: translate(-50%,-50%);
    border-radius: 50%; border: 1.5px dashed rgba(56,189,248,.75);
  }
  .screen-box.show-circle .circle-guide { display: block; }
  .empty-hint {
    color: var(--muted); font-size: 12px; text-align: center; padding: 18px; line-height: 1.6;
  }

  .bar-wrap {
    height: 8px; background: #0a0d13; border-radius: 999px; overflow: hidden; border: 1px solid var(--border);
  }
  .bar-fill {
    height: 100%; width: 0%; background: linear-gradient(90deg, #22c55e, #38bdf8); transition: width .2s ease;
  }
  .bar-fill.warn { background: linear-gradient(90deg, #f59e0b, #ef4444); }

  .specs-grid {
    display: grid; grid-template-columns: 1fr 1fr; gap: 6px 10px; font-size: 12px;
  }
  .spec-item { display: flex; justify-content: space-between; color: var(--muted); }
  .spec-item span:last-child { color: var(--text); font-weight: 600; font-variant-numeric: tabular-nums; }

  .tabs { display: flex; gap: 8px; }
  .tab {
    flex: 1; text-align: center; padding: 7px 10px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--panel2); cursor: pointer; font-weight: 600;
  }
  .tab.active { border-color: var(--accent); background: rgba(56,189,248,.14); color: #e0f2fe; }

  .form-grid {
    display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 14px;
  }
  .field { display: flex; flex-direction: column; gap: 4px; }
  .field label { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; }
  select, input[type="number"] {
    background: #0d111a; color: var(--text); border: 1px solid var(--border);
    border-radius: 7px; padding: 6px 8px; font-family: inherit; font-size: 12.5px; width: 100%;
  }
  input[type="range"] { width: 100%; accent-color: var(--accent); }
  .chk-row { display: flex; align-items: center; gap: 7px; font-size: 12.5px; cursor: pointer; }
  .chk-row input { accent-color: var(--accent); width: 15px; height: 15px; }

  .logbox {
    background: #070a0f; border: 1px solid var(--border); border-radius: 8px;
    padding: 8px 10px; height: 112px; overflow-y: auto;
    font-family: Consolas, "Cascadia Mono", monospace; font-size: 11.5px;
    color: #9fb2cc; white-space: pre-wrap; line-height: 1.45;
  }
  .notice {
    padding: 8px 10px; border-radius: 8px; font-size: 12px; line-height: 1.45;
    background: rgba(245,158,11,.1); border: 1px solid rgba(245,158,11,.35); color: #fde68a;
  }
  .notice.ok { background: rgba(34,197,94,.1); border-color: rgba(34,197,94,.35); color: #bbf7d0; }
  .notice.err { background: rgba(239,68,68,.12); border-color: rgba(239,68,68,.4); color: #fecaca; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .hidden { display: none !important; }
  .view-nav { display: flex; gap: 6px; background: #0c1018; padding: 3px; border-radius: 10px; border: 1px solid var(--border); }
  .view-btn { padding: 5px 12px; border-radius: 7px; border: none; background: transparent; color: var(--muted); font-weight: 600; font-size: 12.5px; cursor: pointer; }
  .view-btn.active { background: linear-gradient(135deg, #2563eb, #0891b2); color: #fff; }
  .fw-grid { display: flex; flex-direction: column; gap: 8px; }
  .fw-item {
    display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px;
    border-radius: 10px; border: 1px solid var(--border); background: var(--panel2); cursor: pointer; transition: .15s;
  }
  .fw-item:hover { border-color: var(--accent); }
  .fw-item.selected { border-color: var(--accent); background: rgba(56,189,248,.12); }
  .fw-item.disabled { opacity: .45; cursor: not-allowed; }
  .fw-tag { font-size: 11px; padding: 1px 7px; border-radius: 999px; background: rgba(56,189,248,.18); color: #7dd3fc; font-weight: 600; }
  .fw-tag.warn { background: rgba(245,158,11,.18); color: #fcd34d; }
  .fw-meta { font-family: Consolas, monospace; font-size: 11px; color: var(--muted); margin-top: 3px; }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0,0,0,.68); display: flex; align-items: center; justify-content: center; z-index: 999;
  }
  .modal-box {
    width: 480px; max-width: 92vw; background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px 20px; box-shadow: 0 20px 50px rgba(0,0,0,.7);
  }
</style>
</head>
<body>
<div class="app">
  <div class="topbar">
    <div class="brand">
      <span>MSI K360 LCD Studio</span>
      <span class="brand-badge">Phase 8 · 传图 + 刷机</span>
    </div>
    <div class="view-nav">
      <button class="view-btn active" id="navMedia" onclick="switchView('media')">媒体传屏 (K360S / GIF)</button>
      <button class="view-btn" id="navFw" onclick="switchView('fw')">固件刷写与恢复</button>
    </div>
    <div class="pills">
      <span class="pill" id="pillHid"><span class="dot"></span>HID MI_01</span>
      <span class="pill" id="pillUsb"><span class="dot"></span>WinUSB MI_00</span>
      <span class="pill" id="pillSvc"><span class="dot"></span>MSI 服务: --</span>
      <span class="pill" id="pillAdmin"><span class="dot"></span>权限: --</span>
      <span class="pill" id="pillFw"><span class="dot"></span>固件: 点击检测</span>
    </div>
    <div class="top-actions">
      <button onclick="refreshStatus()">刷新连接</button>
      <button onclick="queryFw()" id="btnQueryFw">检测固件 CKS</button>
      <button onclick="elevateAdmin()" id="btnElevate" class="warn-btn hidden">管理员重启</button>
    </div>
  </div>

  <div class="main">
    <div class="left-pane">
      <div class="dropzone" id="dropzone" onclick="document.getElementById('fileInput').click()">
        <input type="file" id="fileInput" class="hidden"
               accept=".gif,.png,.jpg,.jpeg,.webp,.bmp,.k360s,.mp4,.mov,.mkv,.webm,.avi,.m4v" />
        <div><strong>点击选择</strong> 或直接 <strong>拖拽文件到此处</strong></div>
        <div style="color:var(--muted);font-size:11.5px;margin-top:3px;">
          支持 GIF / PNG / JPG / WebP / BMP / K360S 及 MP4 等短视频
        </div>
      </div>

      <div class="card preview-stage">
        <div class="row" style="width:100%;justify-content:space-between;">
          <div class="row">
            <button id="btnViewOut" class="preset active" onclick="setPreviewTab('output')">K360 效果预览</button>
            <button id="btnViewSrc" class="preset" onclick="setPreviewTab('source')">原文件</button>
          </div>
          <label class="chk-row" style="font-size:11.5px;color:var(--muted);">
            <input type="checkbox" id="chkCircle" onchange="toggleCircle()" />圆形冷头框
          </label>
        </div>

        <div class="bezel">
          <div class="screen-box" id="screenBox">
            <div class="empty-hint" id="emptyHint">
              尚未加载媒体文件<br />
              <span style="font-size:11px;">支持突破 MSI Center 1 MB 限制，最大 10.00 MiB</span>
            </div>
            <img id="previewImg" class="hidden" alt="preview" />
            <video id="previewVid" class="hidden" controls muted autoplay loop playsinline></video>
            <div class="circle-guide"></div>
          </div>
        </div>
        <div style="font-size:11.5px;color:var(--muted);text-align:center;" id="srcSummary">未选择源文件</div>
      </div>

      <div class="card">
        <div class="card-title">
          <span>目标文件与容量评估</span>
          <span id="capLabel" style="font-size:12px;color:var(--muted);">0 / 10.00 MiB</span>
        </div>
        <div class="bar-wrap" style="margin-bottom:10px;">
          <div class="bar-fill" id="capBar"></div>
        </div>
        <div class="specs-grid">
          <div class="spec-item"><span>分辨率</span><span id="spRes">--</span></div>
          <div class="spec-item"><span>帧数</span><span id="spFrames">--</span></div>
          <div class="spec-item"><span>帧延迟 / FPS</span><span id="spFps">--</span></div>
          <div class="spec-item"><span>Sum16 校验</span><span id="spSum">--</span></div>
          <div class="spec-item"><span>加速路径 / 差分</span><span id="spP5">--</span></div>
          <div class="spec-item"><span>文件大小</span><span id="spSize">--</span></div>
        </div>
      </div>
    </div>

    <div class="right-pane" id="mediaView">
      <div class="card">
        <div class="card-title">
          <span>1. 模式与画质优化设置</span>
          <div class="row" id="presetsRow">
            <button class="preset active" onclick="applyPreset('anime', this)">二次元极清 (256色)</button>
            <button class="preset" onclick="applyPreset('photo', this)">照片自然 (FS抖动)</button>
            <button class="preset" onclick="applyPreset('smooth', this)">轻量化高流畅 (128色)</button>
          </div>
        </div>

        <div class="tabs" style="margin-bottom:12px;">
          <div class="tab active" id="tabK360s" onclick="setMode('k360s')">K360S 极速差分流（Phase 8 · 60 FPS / 真彩 / 无 LZW）</div>
          <div class="tab" id="tabOpt" onclick="setMode('optimize')">标准优化 GIF（Phase 5–8 通用）</div>
          <div class="tab" id="tabRaw" onclick="setMode('raw')">原样直传（GIF / BMP / K360S）</div>
        </div>

        <div id="k360sControls" style="margin-bottom:10px;padding:10px 12px;border-radius:10px;background:rgba(56,189,248,.07);border:1px solid rgba(56,189,248,.28);">
          <div class="form-grid">
            <div class="field">
              <label>K360S 色彩与编码模式</label>
              <select id="k360sPixel" onchange="onK360sPixelChange();scheduleRender()">
                <option value="pal8" selected>PAL8 256色极速 RLE（体积小 + 60 FPS 推荐）</option>
                <option value="rgb565">RGB565 16-bit 真彩 RLE（65,536 色无色带）</option>
              </select>
            </div>
            <div class="field">
              <label>SPI2 16-bit PDMA 总线频率</label>
              <select id="k360sBus" onchange="scheduleRender()">
                <option value="64" selected>64 MHz 16-bit PDMA 极速（推荐）</option>
                <option value="48">48 MHz 16-bit PDMA 保守兼容</option>
              </select>
            </div>
            <div class="field">
              <label class="chk-row" style="margin-top:4px;color:var(--text);">
                <input type="checkbox" id="k360sDelta" checked onchange="scheduleRender()" />启用局部差分编码 (Dirty-Rect Delta)
              </label>
            </div>
            <div class="field">
              <label>差分噪点容差（抑制抖动噪点，大幅提速）</label>
              <select id="k360sTol" onchange="scheduleRender()">
                <option value="0">0（严格逐像素无损差分）</option>
                <option value="1" selected>1（轻度去噪，推荐）</option>
                <option value="2">2（强力压缩与提速）</option>
              </select>
            </div>
          </div>
        </div>

        <div id="optControls">
          <div class="form-grid">
            <div class="field">
              <label>屏幕方向</label>
              <select id="optOrient" onchange="scheduleRender()">
                <option value="portrait">竖屏 (240 × 320)</option>
                <option value="landscape">横屏 (320 × 240)</option>
              </select>
            </div>
            <div class="field">
              <label>缩放裁切方式</label>
              <select id="optFit" onchange="onFitChange()">
                <option value="cover">铺满裁剪 Cover（推荐）</option>
                <option value="fit">完整居中 Fit（黑边留白）</option>
                <option value="stretch">强制拉伸 Stretch</option>
              </select>
            </div>
            <div class="field" id="zoomWrap">
              <label><span>裁切放大倍数</span><span id="valZoom">1.00x</span></label>
              <input type="range" id="optZoom" min="1.0" max="2.5" step="0.05" value="1.0" oninput="syncSliders();scheduleRender()" />
            </div>
            <div class="field" id="panWrap">
              <label><span>水平 / 垂直焦点偏移 (%)</span><span id="valPan">0 / 0</span></label>
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
                <input type="range" id="optPanX" min="-100" max="100" step="2" value="0" oninput="syncSliders();scheduleRender()" title="左右偏移" />
                <input type="range" id="optPanY" min="-100" max="100" step="2" value="0" oninput="syncSliders();scheduleRender()" title="上下偏移" />
              </div>
            </div>
            <div class="field">
              <label>每帧调色板色彩数</label>
              <select id="optColors" onchange="scheduleRender()">
                <option value="256">256 色（GIF 极限画质，推荐）</option>
                <option value="128">128 色（清晰 + 体积减小）</option>
                <option value="64">64 色（极致压缩体积）</option>
              </select>
            </div>
            <div class="field">
              <label>色彩抖动算法</label>
              <select id="optDither" onchange="scheduleRender()">
                <option value="none">无抖动 FastOctree（动漫/文字线条最锐利）</option>
                <option value="floyd">Floyd-Steinberg 抖动（照片/渐变过渡自然）</option>
              </select>
            </div>
            <div class="field">
              <label>播放速度 / 帧延迟</label>
              <select id="optDelayMode" onchange="onDelayModeChange();scheduleRender()">
                <option value="keep">保留源文件原速</option>
                <option value="fixed">自定义统一帧间隔 (ms)</option>
              </select>
            </div>
            <div class="field" id="fixedDelayWrap" style="opacity:.45;">
              <label><span>自定义每帧间隔</span><span id="valDelay">40 ms (25.0 fps)</span></label>
              <input type="range" id="optDelayMs" min="16" max="400" step="1" value="40" disabled oninput="syncSliders();scheduleRender()" />
            </div>
            <div class="field">
              <label>抽帧步长</label>
              <select id="optStep" onchange="scheduleRender()">
                <option value="1">不抽帧（1x 全帧保留）</option>
                <option value="2">每 2 帧取 1 帧</option>
                <option value="3">每 3 帧取 1 帧</option>
              </select>
            </div>
            <div class="field">
              <label id="lblMaxFrames">最大帧数上限（K360S 支持至 4096 帧）</label>
              <input type="number" id="optMaxFrames" min="1" max="4096" value="2048" onchange="scheduleRender()" />
            </div>
          </div>

          <div class="form-grid hidden" id="videoControls" style="margin-top:10px;padding-top:10px;border-top:1px dashed var(--border);">
            <div class="field">
              <label>视频截取起始时间 (秒)</label>
              <input type="number" id="vidStart" min="0" step="0.5" value="0" onchange="scheduleRender()" />
            </div>
            <div class="field">
              <label>截取时长 (秒，最长 30s)</label>
              <input type="number" id="vidDur" min="0.5" max="30" step="0.5" value="5" onchange="scheduleRender()" />
            </div>
            <div class="field">
              <label>视频采样帧率 (FPS)</label>
              <select id="vidFps" onchange="scheduleRender()">
                <option value="10">10 FPS（100ms/帧，小体积）</option>
                <option value="12" selected>12 FPS（80ms/帧，均衡流畅）</option>
                <option value="15">15 FPS（70ms/帧，高流畅）</option>
                <option value="20">20 FPS（50ms/帧，高帧率）</option>
                <option value="25">25 FPS（40ms/帧，极速流畅）</option>
                <option value="33.3">33 FPS（30ms/帧，P6/P7 推荐）</option>
                <option value="50">50 FPS（20ms/帧，P7/P8 极限）</option>
                <option value="60">60 FPS（17ms/帧，Phase 8 K360S 差分满速）</option>
              </select>
            </div>
          </div>
        </div>

        <div id="rawHint" class="notice hidden" style="margin-top:8px;">
          原样直传模式不会重新压缩或裁剪，直接把原始 GIF/BMP 字节写入 K360 外部 Flash。请确保尺寸不超过 240×320 / 320×240，且不含透明镂空像素（否则会降低 Patch 5 行合批加速效率）。
        </div>

        <div class="row" style="margin-top:12px;">
          <button onclick="renderNow()" id="btnRender" disabled>立即生成 / 刷新预览</button>
          <button onclick="downloadOutput()" id="btnDownload" disabled>另存生成的文件</button>
          <span id="renderBusy" style="color:var(--accent);font-size:12px;" class="hidden">正在处理帧并生成编码...</span>
        </div>
      </div>

      <div class="card">
        <div class="card-title">
          <span>2. 写入 K360 设备</span>
          <span id="upPctText" style="font-size:12px;color:var(--accent);">就绪</span>
        </div>

        <div id="adminWarning" class="notice hidden" style="margin-bottom:10px;">
          检测到当前 <b>MSI_Center_Service</b> 正在运行，但本窗口未以管理员身份启动。如果 MSI Center 同时抢占 HID 通道导致校验失败，请点击右上角 <b>「管理员重启」</b> 或在 MSI Center 内暂停刷新后上传。
        </div>
        <div id="renderWarning" class="notice err hidden" style="margin-bottom:10px;"></div>

        <div class="row" style="margin-bottom:10px;gap:18px;">
          <label class="chk-row">
            <input type="checkbox" id="chkStopSvc" checked />上传时自动停止并在完成后恢复 MSI_Center_Service
          </label>
          <label class="chk-row">
            <input type="checkbox" id="chkSwitch" checked />上传后立即切换显示 (CMD 0x70)
          </label>
        </div>

        <details style="margin-bottom:10px;color:var(--muted);font-size:12px;">
          <summary style="cursor:pointer;">高级传输时序参数</summary>
          <div class="row" style="margin-top:8px;">
            <label>每 64KB 擦除等待 (ms): <input type="number" id="advEraseMs" value="350" min="150" max="1500" style="width:90px;margin-left:6px;" /></label>
            <label>分包额外间隔 (ms): <input type="number" id="advPaceMs" value="0" min="0" max="20" step="0.5" style="width:80px;margin-left:6px;" /></label>
          </div>
        </details>

        <div class="row" style="margin-bottom:10px;">
          <button class="primary" id="btnUpload" onclick="startUpload()" disabled style="flex:1;padding:10px 16px;font-size:13.5px;">
            上传并写入 K360 屏幕
          </button>
          <button class="danger hidden" id="btnCancel" onclick="cancelUpload()">中止</button>
        </div>

        <div class="bar-wrap" style="margin-bottom:8px;">
          <div class="bar-fill" id="upBar"></div>
        </div>
        <div class="logbox" id="logBox">[就绪] 请拖入或选择图片 / GIF / 视频文件。</div>
      </div>
    </div>

    <div class="right-pane hidden" id="fwView">
      <div class="card">
        <div class="card-title">
          <span>1. 当前设备与内置校验固件</span>
          <button onclick="loadFwCatalog(true)">刷新固件列表 &amp; 设备 CKS</button>
        </div>

        <div id="fwAdminBanner" class="notice hidden" style="margin-bottom:10px;">
          刷写固件必须使用 <b>管理员权限</b>（用于安全停止 MSI_Center_Service 并独占 USB ISP 通道）。请点击右上角 <b>「管理员重启」</b> 或在开始刷写时自动提权。
        </div>
        <div class="notice ok" style="margin-bottom:10px;">
          内置全部固件均经过 SHA-256 与 16 位校验和双重核验，4/4 官方安全引导与 LDROM 救砖区完整保留，随时可一键回退原厂官方固件（v0005）。
        </div>

        <div class="fw-grid" id="fwList">
          <div style="color:var(--muted);font-size:12px;">正在加载内置固件目录...</div>
        </div>

        <div style="margin-top:10px;padding-top:10px;border-top:1px dashed var(--border);">
          <div class="row" style="justify-content:space-between;">
            <span style="font-size:12px;color:var(--muted);">或加载外部自定义 K360 固件（.bin，自动校验 M481 向量表防变砖）：</span>
            <div>
              <input type="file" id="customFwInput" class="hidden" accept=".bin" />
              <button onclick="document.getElementById('customFwInput').click()">选择外部 .bin 固件</button>
            </div>
          </div>
          <div id="customFwBox" class="fw-item hidden" style="margin-top:8px;" onclick="selectFwAction('flash-custom')">
            <input type="radio" name="fwTarget" id="radCustomFw" value="flash-custom" />
            <div style="flex:1;">
              <div style="font-weight:700;" id="customFwName">自定义固件</div>
              <div class="fw-meta" id="customFwMeta">--</div>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-title">
          <span>2. 执行刷写与 35 秒实机看门狗烤机校验</span>
          <span id="fwPctText" style="font-size:12px;color:var(--accent);">就绪</span>
        </div>

        <div class="notice" style="margin-bottom:10px;">
          <b>刷写须知：</b>刷写期间屏幕会短暂黑屏并重启，全程约 <b>45～60 秒</b>（含自动停服、烧录、校验与 35 秒看门狗存活烤机）。请保持 USB 稳定连接，切勿断电或强行拔线。
        </div>

        <div class="row" style="margin-bottom:10px;">
          <button class="primary" id="btnStartFlash" onclick="promptStartFlash()" style="flex:1;padding:10px 16px;font-size:13.5px;">
            开始刷写选定固件到 K360
          </button>
        </div>

        <div class="bar-wrap" style="margin-bottom:8px;">
          <div class="bar-fill" id="fwBar"></div>
        </div>
        <div class="logbox" id="fwLogBox" style="height:175px;">[固件刷写就绪] 请在上方选择目标固件版本（推荐 Phase 8 旗舰版，或一键回退原厂官方固件）。</div>
      </div>
    </div>
  </div>
</div>

<div class="modal-backdrop hidden" id="flashConfirmModal">
  <div class="modal-box">
    <div style="font-size:15px;font-weight:700;margin-bottom:10px;color:#fef08a;">确认刷写 K360 屏幕固件？</div>
    <div id="flashConfirmBody" style="font-size:12.5px;line-height:1.6;color:var(--text);margin-bottom:14px;"></div>
    <div class="row" style="justify-content:flex-end;">
      <button onclick="closeFlashModal()">取消</button>
      <button class="primary" onclick="confirmStartFlash()">确认无误，立即刷写</button>
    </div>
  </div>
</div>

<script>
const TOKEN = __TOKEN_JSON__;
let currentMode = 'k360s';
let previewTab = 'output';
let sourceInfo = null;
let outputInfo = null;
let renderTimer = null;
let uploadPoller = null;
let lastStatus = null;
let lastFwInfo = null;
let fwCatalog = [];
let selectedFwAction = 'flash-p8';
let customFwInfo = null;
let flashPoller = null;
let printedFwLogCount = 0;

function switchView(view) {
  const isFw = (view === 'fw');
  document.getElementById('navMedia').classList.toggle('active', !isFw);
  document.getElementById('navFw').classList.toggle('active', isFw);
  document.getElementById('mediaView').classList.toggle('hidden', isFw);
  document.getElementById('fwView').classList.toggle('hidden', !isFw);
  if (isFw && fwCatalog.length === 0) {
    loadFwCatalog(false);
  }
}

function appendFwLog(line) {
  const box = document.getElementById('fwLogBox');
  box.textContent += (box.textContent ? '\n' : '') + line;
  box.scrollTop = box.scrollHeight;
}

function selectFwAction(action) {
  selectedFwAction = action;
  document.querySelectorAll('#fwList .fw-item, #customFwBox').forEach(el => el.classList.remove('selected'));
  if (action === 'flash-custom') {
    document.getElementById('customFwBox').classList.add('selected');
    document.getElementById('radCustomFw').checked = true;
  } else {
    const el = document.getElementById('fwItem_' + action);
    if (el) {
      el.classList.add('selected');
      const rad = el.querySelector('input[type="radio"]');
      if (rad) rad.checked = true;
    }
  }
}

async function loadFwCatalog(alsoQueryLive) {
  try {
    const res = await fetch('/api/fw/catalog');
    const j = await res.json();
    fwCatalog = j.catalog || [];
    const list = document.getElementById('fwList');
    list.innerHTML = '';
    fwCatalog.forEach(item => {
      const div = document.createElement('div');
      div.id = 'fwItem_' + item.action;
      div.className = 'fw-item' + (!item.verified ? ' disabled' : '') + (item.action === selectedFwAction ? ' selected' : '');
      const tagCls = item.action === 'rollback-stock' ? 'fw-tag warn' : 'fw-tag';
      const statusTxt = item.verified ? 'SHA-256 校验通过' : (item.available ? '校验失败' : '未内置');
      div.innerHTML =
        `<input type="radio" name="fwTarget" value="${item.action}" ${item.action === selectedFwAction ? 'checked' : ''} ${!item.verified ? 'disabled' : ''} />` +
        `<div style="flex:1;">` +
        `  <div class="row" style="justify-content:space-between;">` +
        `    <span style="font-weight:700;">${item.name}</span>` +
        `    <span class="${tagCls}">${item.tag} · CKS ${item.sum16}</span>` +
        `  </div>` +
        `  <div style="font-size:12px;color:var(--muted);margin-top:3px;">${item.desc}</div>` +
        `  <div class="fw-meta">${fmtBytes(item.size)} · ${statusTxt} · SHA256=${(item.sha256 || '').slice(0, 16)}...</div>` +
        `</div>`;
      if (item.verified) {
        div.onclick = () => selectFwAction(item.action);
      }
      list.appendChild(div);
    });
    if (alsoQueryLive) {
      await queryFw();
      await refreshStatus();
    }
  } catch (err) {
    appendFwLog('[加载失败] ' + err);
  }
}

function promptStartFlash() {
  if (!lastStatus || !lastStatus.is_admin) {
    if (confirm('刷写固件需要管理员权限。是否立即弹出 UAC 以管理员身份重启本工具？')) {
      elevateAdmin();
    }
    return;
  }
  let label = '', sum16 = '', sha = '', sz = 0;
  if (selectedFwAction === 'flash-custom') {
    if (!customFwInfo) {
      appendFwLog('[提示] 请先选择一个有效的自定义 .bin 固件文件。');
      return;
    }
    label = '自定义固件: ' + customFwInfo.filename;
    sum16 = customFwInfo.sum16;
    sha = customFwInfo.sha256;
    sz = customFwInfo.size;
  } else {
    const it = fwCatalog.find(x => x.action === selectedFwAction);
    if (!it || !it.verified) {
      appendFwLog('[提示] 所选固件不可用或未通过校验。');
      return;
    }
    label = it.name;
    sum16 = it.sum16;
    sha = it.sha256;
    sz = it.size;
  }
  document.getElementById('flashConfirmBody').innerHTML =
    `<b>目标版本：</b>${label}<br />` +
    `<b>文件大小：</b>${sz.toLocaleString()} B &nbsp;|&nbsp; <b>预期 CKS：</b><code>${sum16}</code><br />` +
    `<b>SHA-256：</b><code style="font-size:11px;word-break:break-all;">${sha}</code><br /><br />` +
    `<span style="color:#fcd34d;">刷写期间请勿断开 USB 或关闭窗口，全程约 45～60 秒。</span>`;
  document.getElementById('flashConfirmModal').classList.remove('hidden');
}

function closeFlashModal() {
  document.getElementById('flashConfirmModal').classList.add('hidden');
}

async function confirmStartFlash() {
  closeFlashModal();
  const res = await fetch('/api/fw/flash', {
    method: 'POST',
    headers: apiHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ action: selectedFwAction }),
  });
  const j = await res.json();
  if (!j.ok) {
    appendFwLog('[启动刷写失败] ' + j.error);
    return;
  }
  printedFwLogCount = 0;
  document.getElementById('btnStartFlash').disabled = true;
  pollFlashProgress();
}

async function pollFlashProgress() {
  if (flashPoller) clearTimeout(flashPoller);
  const res = await fetch('/api/fw/progress');
  const st = await res.json();
  document.getElementById('fwBar').style.width = (st.pct || 0).toFixed(1) + '%';
  document.getElementById('fwPctText').textContent =
    st.running ? `${st.pct.toFixed(0)}% · ${st.detail || st.stage}` : (st.success ? '100% 刷写成功!' : (st.error ? '失败' : '就绪'));
  while (printedFwLogCount < (st.logs || []).length) {
    appendFwLog(st.logs[printedFwLogCount++]);
  }
  if (st.running) {
    flashPoller = setTimeout(pollFlashProgress, 400);
  } else {
    document.getElementById('btnStartFlash').disabled = false;
    if (st.error) appendFwLog('[刷写错误] ' + st.error);
    await refreshStatus();
    await queryFw();
  }
}

function apiHeaders(extra) {
  return Object.assign({ 'X-K360-Token': TOKEN }, extra || {});
}

function appendLog(line) {
  const box = document.getElementById('logBox');
  box.textContent += (box.textContent ? '\n' : '') + line;
  box.scrollTop = box.scrollHeight;
}

function fmtBytes(b) {
  if (b == null) return '--';
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1048576).toFixed(2) + ' MiB';
}

function syncSliders() {
  document.getElementById('valZoom').textContent = parseFloat(document.getElementById('optZoom').value).toFixed(2) + 'x';
  document.getElementById('valPan').textContent =
    document.getElementById('optPanX').value + ' / ' + document.getElementById('optPanY').value;
  const ms = parseInt(document.getElementById('optDelayMs').value, 10);
  document.getElementById('valDelay').textContent = ms + ' ms (' + (1000 / ms).toFixed(1) + ' fps)';
}

function onFitChange() {
  const fit = document.getElementById('optFit').value;
  const isCov = (fit === 'cover');
  document.getElementById('zoomWrap').style.opacity = isCov ? '1' : '0.45';
  document.getElementById('panWrap').style.opacity = isCov ? '1' : '0.45';
  scheduleRender();
}

function onDelayModeChange() {
  const fixed = document.getElementById('optDelayMode').value === 'fixed';
  document.getElementById('optDelayMs').disabled = !fixed;
  document.getElementById('fixedDelayWrap').style.opacity = fixed ? '1' : '0.45';
}

function toggleCircle() {
  document.getElementById('screenBox').classList.toggle('show-circle', document.getElementById('chkCircle').checked);
}

function onK360sPixelChange() {
  const isTrueColor = document.getElementById('k360sPixel').value === 'rgb565';
  document.getElementById('optColors').disabled = (currentMode === 'k360s' && isTrueColor);
  document.getElementById('optDither').disabled = (currentMode === 'k360s' && isTrueColor);
}

function setMode(mode) {
  currentMode = mode;
  document.getElementById('tabK360s').classList.toggle('active', mode === 'k360s');
  document.getElementById('tabOpt').classList.toggle('active', mode === 'optimize');
  document.getElementById('tabRaw').classList.toggle('active', mode === 'raw');
  document.getElementById('k360sControls').classList.toggle('hidden', mode !== 'k360s');
  document.getElementById('optControls').classList.toggle('hidden', mode === 'raw');
  document.getElementById('rawHint').classList.toggle('hidden', mode !== 'raw');
  document.getElementById('presetsRow').style.visibility = mode !== 'raw' ? 'visible' : 'hidden';

  const delayInput = document.getElementById('optDelayMs');
  const maxF = document.getElementById('optMaxFrames');
  if (mode === 'k360s') {
    delayInput.min = '16';
    delayInput.step = '1';
    maxF.max = '4096';
    document.getElementById('lblMaxFrames').textContent = '最大帧数上限（K360S 支持至 4096 帧）';
  } else {
    delayInput.min = '20';
    delayInput.step = '10';
    if (parseInt(delayInput.value, 10) < 20) delayInput.value = '20';
    maxF.max = '1024';
    if (parseInt(maxF.value, 10) > 1024) maxF.value = '1024';
    document.getElementById('lblMaxFrames').textContent = '最大帧数上限（Patch 4 O(1) 上限 1024）';
  }
  onK360sPixelChange();
  syncSliders();
  if (sourceInfo) renderNow();
}

function applyPreset(name, btn) {
  document.querySelectorAll('#presetsRow .preset').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  if (currentMode === 'raw') setMode('k360s');
  if (name === 'anime') {
    document.getElementById('optColors').value = '256';
    document.getElementById('optDither').value = 'none';
    document.getElementById('optDelayMode').value = 'keep';
  } else if (name === 'photo') {
    document.getElementById('optColors').value = '256';
    document.getElementById('optDither').value = 'floyd';
    document.getElementById('optDelayMode').value = 'keep';
  } else if (name === 'smooth') {
    document.getElementById('optColors').value = '128';
    document.getElementById('optDither').value = 'none';
    document.getElementById('optDelayMode').value = 'fixed';
    document.getElementById('optDelayMs').value = (currentMode === 'k360s') ? '33' : '80';
  }
  syncSliders();
  onDelayModeChange();
  if (sourceInfo) renderNow();
}

function setPreviewTab(tab) {
  previewTab = tab;
  document.getElementById('btnViewOut').classList.toggle('active', tab === 'output');
  document.getElementById('btnViewSrc').classList.toggle('active', tab === 'source');
  updatePreviewMedia();
}

function updatePreviewMedia() {
  const box = document.getElementById('screenBox');
  const img = document.getElementById('previewImg');
  const vid = document.getElementById('previewVid');
  const empty = document.getElementById('emptyHint');
  const orient = (currentMode !== 'raw') ? document.getElementById('optOrient').value :
    ((outputInfo && outputInfo.width > outputInfo.height) ? 'landscape' : 'portrait');
  box.classList.toggle('landscape', orient === 'landscape');

  if (!sourceInfo) {
    empty.classList.remove('hidden'); img.classList.add('hidden'); vid.classList.add('hidden');
    return;
  }
  empty.classList.add('hidden');
  const ts = Date.now();
  if (previewTab === 'source' && sourceInfo.is_video && (sourceInfo.ext === '.mp4' || sourceInfo.ext === '.webm' || sourceInfo.ext === '.m4v')) {
    img.classList.add('hidden');
    vid.classList.remove('hidden');
    vid.src = '/api/preview/source?t=' + ts;
  } else if (previewTab === 'source') {
    vid.pause(); vid.classList.add('hidden');
    img.classList.remove('hidden');
    img.src = sourceInfo.is_video ? ('/api/preview/output?t=' + ts) : ('/api/preview/source?t=' + ts);
  } else {
    vid.pause(); vid.classList.add('hidden');
    if (outputInfo) {
      img.classList.remove('hidden');
      img.src = '/api/preview/output?t=' + ts;
    } else {
      img.classList.add('hidden');
      empty.classList.remove('hidden');
    }
  }
}

function updateAdminBanner() {
  if (!lastStatus) return;
  const svcRun = lastStatus.service_status === 'Running';
  const admin = !!lastStatus.is_admin;
  const wantStop = document.getElementById('chkStopSvc').checked;
  document.getElementById('adminWarning').classList.toggle('hidden', !(svcRun && !admin && wantStop));
  document.getElementById('fwAdminBanner').classList.toggle('hidden', admin);
  document.getElementById('chkStopSvc').disabled = false;
}

async function refreshStatus() {
  const res = await fetch('/api/status');
  const st = await res.json();
  lastStatus = st;
  const pHid = document.getElementById('pillHid');
  pHid.className = 'pill ' + (st.hid ? 'ok' : 'err');
  pHid.innerHTML = '<span class="dot"></span>HID MI_01: ' + (st.hid ? '正常' : '未找到');

  const pUsb = document.getElementById('pillUsb');
  pUsb.className = 'pill ' + (st.winusb ? 'ok' : 'err');
  pUsb.innerHTML = '<span class="dot"></span>WinUSB MI_00: ' + (st.winusb ? '正常' : '未找到');

  const pSvc = document.getElementById('pillSvc');
  const svcRun = st.service_status === 'Running';
  pSvc.className = 'pill ' + (svcRun ? 'warn' : 'ok');
  pSvc.innerHTML = '<span class="dot"></span>MSI 服务: ' + (st.service_status || '未运行');

  const pAdm = document.getElementById('pillAdmin');
  pAdm.className = 'pill ' + (st.is_admin ? 'ok' : 'warn');
  pAdm.innerHTML = '<span class="dot"></span>' + (st.is_admin ? '管理员权限' : '普通权限');
  document.getElementById('btnElevate').classList.toggle('hidden', !!st.is_admin);
  updateAdminBanner();
  updateUploadBtn();
}

async function queryFw() {
  const pFw = document.getElementById('pillFw');
  const btn = document.getElementById('btnQueryFw');
  btn.disabled = true;
  pFw.className = 'pill';
  pFw.innerHTML = '<span class="dot"></span>固件检测中...';
  try {
    const res = await fetch('/api/query-fw');
    const fw = await res.json();
    if (fw.ok) {
      lastFwInfo = fw;
      pFw.className = 'pill ' + (fw.supports_10mb ? 'ok' : 'warn');
      pFw.innerHTML = '<span class="dot"></span>' + fw.fw_label + ' (' + fw.cks + ')';
      appendLog('[固件检测] APROM=' + fw.aprom + ' CKS=' + fw.cks + ' -> ' + fw.fw_label);
      if (outputInfo) renderOutputStats();
    } else {
      pFw.className = 'pill err';
      pFw.innerHTML = '<span class="dot"></span>检测失败';
      appendLog('[固件检测失败] ' + (fw.error || '未知错误'));
    }
  } finally {
    btn.disabled = false;
  }
}

async function elevateAdmin() {
  const res = await fetch('/api/elevate', { method: 'POST', headers: apiHeaders() });
  const r = await res.json();
  if (r.ok) {
    appendLog('[提权成功] 正在以管理员身份打开新窗口...');
    setTimeout(() => window.close(), 250);
  } else {
    appendLog('[提权失败] ' + (r.error || '用户取消了 UAC 授权'));
  }
}

async function handleFile(file) {
  if (!file) return;
  appendLog('[导入] ' + file.name + ' (' + fmtBytes(file.size) + ')...');
  document.getElementById('renderBusy').classList.remove('hidden');
  try {
    const res = await fetch('/api/upload-source', {
      method: 'POST',
      headers: apiHeaders({ 'X-Filename': encodeURIComponent(file.name) }),
      body: file,
    });
    const j = await res.json();
    if (!j.ok) {
      document.getElementById('renderBusy').classList.add('hidden');
      appendLog('[导入失败] ' + j.error);
      return;
    }
    sourceInfo = j.source_info;
    document.getElementById('srcSummary').textContent =
      `${sourceInfo.filename} · ${sourceInfo.width}×${sourceInfo.height} · ${sourceInfo.frames} 帧 · ${fmtBytes(sourceInfo.size)}`;
    document.getElementById('videoControls').classList.toggle('hidden', !sourceInfo.is_video);
    document.getElementById('tabRaw').classList.toggle('hidden', !sourceInfo.supports_raw);
    if (sourceInfo.is_k360s) {
      setMode('raw');
      document.getElementById('btnRender').disabled = false;
      return;
    }
    if (!sourceInfo.supports_raw && currentMode === 'raw') {
      setMode('k360s');
      document.getElementById('btnRender').disabled = false;
      return;
    }
    document.getElementById('btnRender').disabled = false;
    await renderNow();
  } catch (err) {
    document.getElementById('renderBusy').classList.add('hidden');
    const msg = (err && err.message) ? err.message : String(err);
    const rw = document.getElementById('renderWarning');
    rw.textContent = '导入失败：无法连接本地后台服务（请关闭此窗口并重新运行上传工具）';
    rw.classList.remove('hidden');
    appendLog('[导入失败] 本地服务连接中断或请求异常（请关闭窗口后重新打开上传工具）: ' + msg);
  }
}

function scheduleRender() {
  if (!sourceInfo) return;
  if (renderTimer) clearTimeout(renderTimer);
  renderTimer = setTimeout(() => renderNow(), 220);
}

async function renderNow() {
  if (!sourceInfo) return;
  document.getElementById('renderBusy').classList.remove('hidden');
  const payload = {
    mode: currentMode,
    orientation: document.getElementById('optOrient').value,
    fit_mode: document.getElementById('optFit').value,
    zoom: parseFloat(document.getElementById('optZoom').value),
    offset_x: parseFloat(document.getElementById('optPanX').value),
    offset_y: parseFloat(document.getElementById('optPanY').value),
    colors: parseInt(document.getElementById('optColors').value, 10),
    dither: document.getElementById('optDither').value,
    delay_mode: document.getElementById('optDelayMode').value,
    delay_ms: parseInt(document.getElementById('optDelayMs').value, 10),
    frame_step: parseInt(document.getElementById('optStep').value, 10),
    max_frames: parseInt(document.getElementById('optMaxFrames').value, 10) || (currentMode === 'k360s' ? 2048 : 1024),
    start_sec: parseFloat(document.getElementById('vidStart').value) || 0,
    duration_sec: parseFloat(document.getElementById('vidDur').value) || 5,
    video_fps: parseFloat(document.getElementById('vidFps').value) || 12,
    k360s_pixel: document.getElementById('k360sPixel').value,
    k360s_delta: document.getElementById('k360sDelta').checked,
    k360s_tol: parseInt(document.getElementById('k360sTol').value, 10) || 0,
    k360s_64mhz: document.getElementById('k360sBus').value === '64',
  };
  try {
    const res = await fetch('/api/render', {
      method: 'POST',
      headers: apiHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    const j = await res.json();
    if (!j.ok) {
      outputInfo = null;
      const rw = document.getElementById('renderWarning');
      rw.textContent = '转换失败: ' + j.error;
      rw.classList.remove('hidden');
      appendLog('[转换失败] ' + j.error);
      updateUploadBtn();
      return;
    }
    outputInfo = j.output_info;
    document.getElementById('btnDownload').disabled = false;
    renderOutputStats();
    updatePreviewMedia();
    updateUploadBtn();
    const modeTag = (outputInfo.kind === 'K360S')
      ? ('K360S 差分占比 ' + (outputInfo.avg_dirty_pct ?? 100) + '%, ' + (outputInfo.use_64mhz ? '64MHz' : '48MHz'))
      : (outputInfo.patch5_fast_eligible ? '非交错全帧满速' : '兼容路径');
    appendLog(
      '[就绪] 生成完成: ' + outputInfo.width + '×' + outputInfo.height +
      ' · ' + outputInfo.frames + ' 帧 · ' + fmtBytes(outputInfo.size) +
      ' (' + (outputInfo.frames > 1 ? (outputInfo.est_fps + ' fps') : '静态') +
      ', ' + modeTag + ')'
    );
  } catch (err) {
    outputInfo = null;
    const msg = (err && err.message) ? err.message : String(err);
    const rw = document.getElementById('renderWarning');
    rw.textContent = '转换失败：无法连接本地后台服务（' + msg + '）';
    rw.classList.remove('hidden');
    appendLog('[转换失败] 无法连接本地服务: ' + msg);
    updateUploadBtn();
  } finally {
    document.getElementById('renderBusy').classList.add('hidden');
  }
}

function renderOutputStats() {
  if (!outputInfo) return;
  const maxB = 10485756;
  const pct = Math.min(100, (outputInfo.size / maxB) * 100);
  document.getElementById('capLabel').textContent = `${fmtBytes(outputInfo.size)} / 10.00 MiB (${pct.toFixed(1)}%)`;
  const bar = document.getElementById('capBar');
  bar.style.width = pct.toFixed(1) + '%';
  bar.classList.toggle('warn', !outputInfo.fits_p5_10mb);

  document.getElementById('spRes').textContent = `${outputInfo.width} × ${outputInfo.height}`;
  document.getElementById('spFrames').textContent = `${outputInfo.frames} 帧`;
  document.getElementById('spFps').textContent =
    outputInfo.frames > 1 ? `${outputInfo.avg_delay_ms || '--'} ms (${outputInfo.est_fps || '--'} fps)` : '静态单帧';
  document.getElementById('spSum').textContent = '0x' + outputInfo.sum16.toString(16).toUpperCase().padStart(4, '0');
  if (outputInfo.kind === 'K360S') {
    document.getElementById('spP5').textContent =
      `K360S 差分 ${outputInfo.avg_dirty_pct ?? 100}% (${outputInfo.use_64mhz ? '64MHz' : '48MHz'})`;
  } else {
    document.getElementById('spP5').textContent = outputInfo.patch5_fast_eligible ? '满速 (无透明镂空)' : '将走兼容路径';
  }
  document.getElementById('spSize').textContent = outputInfo.size.toLocaleString() + ' B';

  const warns = [];
  if (!outputInfo.fits_p5_10mb) warns.push('文件超过 10.00 MiB 分区上限，无法上传！请调高抽帧步长或降低色彩/帧率/开启差分。');
  if (!outputInfo.fits_lcd_dims) warns.push('当前尺寸非 240×320 或 320×240，原样直传可能画面偏大或被裁切。');
  if (outputInfo.kind === 'K360S' && lastFwInfo && lastFwInfo.ok && !lastFwInfo.supports_k360s) {
    warns.push('当前设备固件不是 Phase 8（不支持 K360S 流格式），请先刷入 Phase 8 (flash-p8) 或切换为「标准优化 GIF」！');
  }
  if (outputInfo.kind !== 'K360S' && !outputInfo.fits_p4_1024f) warns.push('GIF 帧数超过 1024，将回退线性索引模式（或改用 K360S 支持至 4096 帧）。');
  if (outputInfo.has_transparency) warns.push('包含透明像素，建议使用「K360S 极速差分流」或「标准优化 GIF」消除透明底。');
  const rw = document.getElementById('renderWarning');
  rw.textContent = warns.join(' ');
  rw.classList.toggle('hidden', warns.length === 0);
}

function updateUploadBtn() {
  const ready = !!(outputInfo && outputInfo.fits_p5_10mb && lastStatus && lastStatus.hid && lastStatus.winusb);
  document.getElementById('btnUpload').disabled = !ready;
}

function downloadOutput() {
  window.location.href = '/api/download/output?t=' + Date.now();
}

async function startUpload() {
  if (!outputInfo) return;
  const stopSvc = document.getElementById('chkStopSvc').checked;
  if (stopSvc && lastStatus && lastStatus.service_status === 'Running' && !lastStatus.is_admin) {
    appendLog('[提示] 需要管理员权限才能停止 MSI_Center_Service。请点右上角「管理员重启」，或取消勾选该项。');
    return;
  }
  const body = {
    stop_service: stopSvc,
    no_switch: !document.getElementById('chkSwitch').checked,
    erase_ms_per_block: parseInt(document.getElementById('advEraseMs').value, 10) || 350,
    pace_ms: parseFloat(document.getElementById('advPaceMs').value) || 0,
  };
  const res = await fetch('/api/flash-upload', {
    method: 'POST',
    headers: apiHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(body),
  });
  const j = await res.json();
  if (!j.ok) {
    appendLog('[启动上传失败] ' + j.error);
    return;
  }
  printedLogCount = 0;
  document.getElementById('btnUpload').disabled = true;
  document.getElementById('btnCancel').classList.remove('hidden');
  pollProgress();
}

async function cancelUpload() {
  await fetch('/api/upload-cancel', { method: 'POST', headers: apiHeaders() });
}

let printedLogCount = 0;
async function pollProgress() {
  if (uploadPoller) clearTimeout(uploadPoller);
  const res = await fetch('/api/upload-progress');
  const st = await res.json();
  document.getElementById('upBar').style.width = (st.pct || 0).toFixed(1) + '%';
  document.getElementById('upPctText').textContent =
    st.running ? `${st.pct.toFixed(1)}% · ${st.detail || st.stage}` : (st.success ? '100% 完成!' : (st.error ? '失败' : '就绪'));
  while (printedLogCount < (st.logs || []).length) {
    appendLog(st.logs[printedLogCount++]);
  }
  if (st.running) {
    uploadPoller = setTimeout(pollProgress, 250);
  } else {
    document.getElementById('btnCancel').classList.add('hidden');
    if (st.error) appendLog('[错误] ' + st.error);
    refreshStatus();
  }
}

// Drag & Drop & File input
const dz = document.getElementById('dropzone');
['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, e => {
  e.preventDefault(); e.stopPropagation(); dz.classList.add('dragover');
}));
['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, e => {
  e.preventDefault(); e.stopPropagation(); dz.classList.remove('dragover');
}));
dz.addEventListener('drop', e => {
  const files = e.dataTransfer.files;
  if (files && files.length > 0) handleFile(files[0]);
});
document.getElementById('fileInput').addEventListener('change', e => {
  if (e.target.files && e.target.files.length > 0) {
    const f = e.target.files[0];
    e.target.value = '';
    handleFile(f);
  }
});
document.getElementById('chkStopSvc').addEventListener('change', updateAdminBanner);
document.getElementById('customFwInput').addEventListener('change', async e => {
  if (!e.target.files || !e.target.files.length) return;
  const f = e.target.files[0];
  e.target.value = '';
  appendFwLog('[校验自定义固件] ' + f.name + ' (' + fmtBytes(f.size) + ')...');
  try {
    const res = await fetch('/api/fw/inspect-custom', {
      method: 'POST',
      headers: apiHeaders({ 'X-Filename': encodeURIComponent(f.name) }),
      body: f,
    });
    const j = await res.json();
    if (!j.ok) {
      appendFwLog('[校验未通过] ' + j.error);
      return;
    }
    customFwInfo = j.fw_info;
    document.getElementById('customFwName').textContent = `${customFwInfo.filename} (${customFwInfo.known_label})`;
    document.getElementById('customFwMeta').textContent =
      `${fmtBytes(customFwInfo.size)} · CKS=${customFwInfo.sum16} · Vector SP=${customFwInfo.vec_sp} Reset=${customFwInfo.vec_reset} · SHA256=${customFwInfo.sha256.slice(0,16)}...`;
    document.getElementById('customFwBox').classList.remove('hidden');
    selectFwAction('flash-custom');
    appendFwLog('[自定义固件通过校验] ' + customFwInfo.filename + ' CKS=' + customFwInfo.sum16);
  } catch (err) {
    appendFwLog('[校验异常] ' + err);
  }
});

// Heartbeat & Clean exit on window close
let hbFails = 0;
let hbWarned = false;
setInterval(() => {
  fetch('/api/heartbeat', { method: 'POST', headers: apiHeaders() })
    .then(r => {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      hbFails = 0;
      hbWarned = false;
    })
    .catch(() => {
      hbFails += 1;
      if (hbFails >= 2 && !hbWarned) {
        hbWarned = true;
        const rw = document.getElementById('renderWarning');
        rw.textContent = '本地后台服务已断开，请关闭当前窗口后重新运行上传工具。';
        rw.classList.remove('hidden');
        appendLog('[警告] 本地后台服务已断开，请关闭当前窗口后重新启动工具。');
      }
    });
}, 2500);
window.addEventListener('beforeunload', () => {
  navigator.sendBeacon('/api/shutdown?token=' + encodeURIComponent(TOKEN));
});

// Boot init
syncSliders();
onFitChange();
onDelayModeChange();
refreshStatus();
queryFw();
if (__HAS_PRELOAD__) {
  fetch('/api/initial-state').then(r => r.json()).then(j => {
    if (j.source_info) {
      sourceInfo = j.source_info;
      outputInfo = j.output_info;
      document.getElementById('srcSummary').textContent =
        `${sourceInfo.filename} · ${sourceInfo.width}×${sourceInfo.height} · ${sourceInfo.frames} 帧 · ${fmtBytes(sourceInfo.size)}`;
      document.getElementById('videoControls').classList.toggle('hidden', !sourceInfo.is_video);
      document.getElementById('tabRaw').classList.toggle('hidden', !sourceInfo.supports_raw);
      document.getElementById('btnRender').disabled = false;
      document.getElementById('btnDownload').disabled = !outputInfo;
      renderOutputStats();
      updatePreviewMedia();
      updateUploadBtn();
    }
  });
}
</script>
</body>
</html>
"""


def make_handler(state: AppState):
    class K360GuiHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send_json(self, code, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code, mime, data, extra_headers=None):
            self.send_response(code)
            self.send_header("Content-Type", mime)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _check_csrf(self):
            tok = self.headers.get("X-K360-Token", "")
            if tok == state.token:
                return True
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            if qs.get("token", [""])[0] == state.token:
                return True
            self._send_json(403, {"ok": False, "error": "Invalid X-K360-Token"})
            return False

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/":
                with state.lock:
                    state.ui_connected = True
                    state.last_heartbeat = time.time()
                    has_preload = state.source_info is not None
                html = HTML_TEMPLATE.replace("__TOKEN_JSON__", json.dumps(state.token))
                html = html.replace("__HAS_PRELOAD__", "true" if has_preload else "false")
                self._send_bytes(200, "text/html; charset=utf-8", html.encode("utf-8"))
                return

            if path == "/api/status":
                st = k360.probe_device_status()
                st["ffmpeg_available"] = bool(state.ffmpeg_exe)
                st["upload_running"] = state.is_upload_running()
                st["flash_running"] = state.is_flash_running()
                self._send_json(200, st)
                return

            if path == "/api/fw/catalog":
                with state.lock:
                    fq = state.fw_query
                    cfw = state.custom_fw_info
                self._send_json(200, {"ok": True, "catalog": get_firmware_catalog(), "live_fw": fq, "custom_fw": cfw})
                return

            if path == "/api/fw/progress":
                with state.lock:
                    snap = dict(state.flash_job)
                    snap["logs"] = list(state.flash_job["logs"])
                self._send_json(200, snap)
                return

            if path == "/api/initial-state":
                with state.lock:
                    self._send_json(200, {"source_info": state.source_info, "output_info": state.output_info})
                return

            if path == "/api/query-fw":
                state.begin_op()
                try:
                    res = query_live_fw_checksum()
                    with state.lock:
                        state.fw_query = res
                    self._send_json(200, res)
                finally:
                    state.end_op()
                return

            if path == "/api/preview/source":
                with state.lock:
                    sp = state.source_path
                    si = state.source_info
                if not sp or not os.path.isfile(sp):
                    self.send_error(404)
                    return
                with open(sp, "rb") as f:
                    self._send_bytes(200, (si or {}).get("preview_mime", "application/octet-stream"), f.read())
                return

            if path == "/api/preview/output":
                with state.lock:
                    pb = state.preview_bytes or state.output_bytes
                    pm = state.preview_mime if state.preview_bytes else None
                if not pb:
                    self.send_error(404)
                    return
                mime = pm or ("image/bmp" if pb[:2] == b"BM" else "image/gif")
                self._send_bytes(200, mime, pb)
                return

            if path == "/api/download/output":
                with state.lock:
                    ob = state.output_bytes
                    name = state.output_name
                if not ob:
                    self.send_error(404)
                    return
                if ob[:4] == b"K360":
                    mime = "application/octet-stream"
                else:
                    mime = "image/bmp" if ob[:2] == b"BM" else "image/gif"
                self._send_bytes(
                    200,
                    mime,
                    ob,
                    extra_headers={"Content-Disposition": f'attachment; filename="{name}"'},
                )
                return

            if path == "/api/upload-progress":
                with state.lock:
                    snap = dict(state.upload_job)
                    snap["logs"] = list(state.upload_job["logs"])
                self._send_json(200, snap)
                return

            self.send_error(404)

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._check_csrf():
                return

            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) if length > 0 else b""

            if path == "/api/heartbeat":
                with state.lock:
                    state.ui_connected = True
                    state.last_heartbeat = time.time()
                self._send_json(200, {"ok": True})
                return

            if path == "/api/shutdown":
                busy = state.is_any_job_running()
                if not busy:
                    state.shutdown_event.set()
                self._send_json(200, {"ok": True, "deferred": busy})
                return

            if path == "/api/elevate":
                try:
                    if getattr(sys, "frozen", False):
                        use_exe = sys.executable
                        args = ""
                        cwd = os.path.dirname(use_exe)
                        show_cmd = 1
                    else:
                        exe = sys.executable
                        pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
                        if not os.path.isfile(pyw):
                            cand311 = os.path.expandvars(r"%LOCALAPPDATA%\Programs\Python\Python311\pythonw.exe")
                            if os.path.isfile(cand311):
                                pyw = cand311
                        use_exe = pyw if os.path.isfile(pyw) else exe
                        show_cmd = 1 if use_exe.lower().endswith("pythonw.exe") else 0
                        args = f'"{os.path.abspath(__file__)}"'
                        cwd = SCRIPT_DIR
                    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", use_exe, args, cwd, show_cmd)
                    if ret <= 32:
                        self._send_json(200, {"ok": False, "error": f"ShellExecuteW failed code={ret}"})
                        return
                    threading.Timer(0.6, state.shutdown_event.set).start()
                    self._send_json(200, {"ok": True})
                except Exception as exc:
                    self._send_json(200, {"ok": False, "error": str(exc)})
                return

            if path == "/api/fw/inspect-custom":
                state.begin_op()
                try:
                    raw_name = urllib.parse.unquote(self.headers.get("X-Filename", "custom.bin"))
                    base = os.path.basename(raw_name) or "custom.bin"
                    fw_info = inspect_custom_fw_bytes(body, base)
                    dst = os.path.join(state.temp_dir, "custom_fw.bin")
                    with open(dst, "wb") as f:
                        f.write(body)
                    with state.lock:
                        state.custom_fw_path = dst
                        state.custom_fw_info = fw_info
                    self._send_json(200, {"ok": True, "fw_info": fw_info})
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                finally:
                    state.end_op()
                return

            if path == "/api/fw/flash":
                try:
                    opts = json.loads(body.decode("utf-8") or "{}")
                except Exception:
                    opts = {}
                action = str(opts.get("action", "")).strip()
                allowed_actions = {s["action"] for s in BUILTIN_FW_SPECS} | {"flash-custom"}
                if action not in allowed_actions:
                    self._send_json(400, {"ok": False, "error": f"不支持的刷写目标: {action}"})
                    return
                if not k360._is_admin():
                    self._send_json(403, {"ok": False, "error": "刷写固件需要管理员权限，请点击右上角「管理员重启」后再执行。"})
                    return
                ps_script = os.path.join(SCRIPT_DIR, "k360_flash_p2.ps1")
                if not os.path.isfile(ps_script):
                    self._send_json(500, {"ok": False, "error": f"未找到刷写脚本: {ps_script}"})
                    return

                with state.lock:
                    if state.upload_job["running"] or state.flash_job["running"]:
                        self._send_json(409, {"ok": False, "error": "已有上传或刷写任务正在执行，请等待完成。"})
                        return
                    custom_path = state.custom_fw_path if action == "flash-custom" else ""
                    if action == "flash-custom" and (not custom_path or not os.path.isfile(custom_path)):
                        self._send_json(400, {"ok": False, "error": "尚未加载并通过校验的自定义 .bin 固件。"})
                        return
                    state.flash_job = {
                        "running": True,
                        "action": action,
                        "target_label": action,
                        "stage": "starting",
                        "pct": 5.0,
                        "detail": "正在启动 32 位刷写引擎...",
                        "error": None,
                        "success": False,
                        "logs": [f"[开始刷写] Action={action}"],
                    }

                def _fw_worker():
                    state.begin_op()
                    try:
                        ps_x86 = os.path.join(
                            os.environ.get("WINDIR", r"C:\Windows"),
                            r"SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
                        )
                        if not os.path.isfile(ps_x86):
                            ps_x86 = "powershell"
                        cmd = [ps_x86, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_script, "-Action", action]
                        if custom_path:
                            cmd.extend(["-CustomBinPath", custom_path])
                        proc = subprocess.Popen(
                            cmd,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT,
                            text=True,
                            bufsize=1,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                        )
                        assert proc.stdout is not None
                        for raw_line in proc.stdout:
                            ln = raw_line.rstrip("\r\n")
                            if not ln:
                                continue
                            pct, detail = _flash_stage_from_line(ln)
                            with state.lock:
                                state.flash_job["logs"].append(ln)
                                if pct is not None:
                                    state.flash_job["pct"] = pct
                                    state.flash_job["detail"] = detail
                        rc = proc.wait()
                        with state.lock:
                            state.flash_job["running"] = False
                            if rc == 0:
                                state.flash_job["success"] = True
                                state.flash_job["pct"] = 100.0
                                state.flash_job["detail"] = "刷写与校验全部通过！"
                            else:
                                state.flash_job["success"] = False
                                state.flash_job["error"] = f"刷写脚本退出码 {rc}，请查看上方日志详情。"
                    except Exception as exc:
                        with state.lock:
                            state.flash_job["running"] = False
                            state.flash_job["success"] = False
                            state.flash_job["error"] = str(exc)
                    finally:
                        state.end_op()

                threading.Thread(target=_fw_worker, daemon=True).start()
                self._send_json(200, {"ok": True})
                return

            if path == "/api/upload-source":
                state.begin_op()
                try:
                    raw_name = urllib.parse.unquote(self.headers.get("X-Filename", "media.gif"))
                    base = os.path.basename(raw_name) or "media.gif"
                    ext = os.path.splitext(base)[1].lower()
                    if ext not in IMAGE_EXTS and ext not in VIDEO_EXTS:
                        raise ValueError(f"不支持的文件格式: {ext}")
                    dst = os.path.join(state.temp_dir, "src" + ext)
                    with open(dst, "wb") as f:
                        f.write(body)
                    sinfo = inspect_source_file(dst, base, state.ffmpeg_exe)
                    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.splitext(base)[0]) or "k360_custom"
                    with state.lock:
                        state.source_path = dst
                        state.source_name = base
                        state.source_info = sinfo
                        state.output_name = f"{stem}_k360.gif"
                    self._send_json(200, {"ok": True, "source_info": sinfo})
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                finally:
                    state.end_op()
                return

            if path == "/api/render":
                state.begin_op()
                try:
                    opts = json.loads(body.decode("utf-8") or "{}")
                    with state.lock:
                        sp = state.source_path
                        si = state.source_info
                    if not sp or not si:
                        raise ValueError("尚未导入源文件")
                    out_bytes, out_info, prev_bytes, prev_mime = render_k360_payload(sp, si, opts, state.ffmpeg_exe)
                    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.splitext(state.source_name or "k360_custom")[0]) or "k360_custom"
                    ext_out = ".k360s" if out_bytes[:4] == b"K360" else (".bmp" if out_bytes[:2] == b"BM" else ".gif")
                    with state.lock:
                        state.output_bytes = out_bytes
                        state.output_info = out_info
                        state.preview_bytes = prev_bytes
                        state.preview_mime = prev_mime
                        state.output_name = f"{stem}_k360{ext_out}"
                        state.output_version += 1
                    self._send_json(200, {"ok": True, "output_info": out_info, "version": state.output_version})
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                finally:
                    state.end_op()
                return

            if path == "/api/flash-upload":
                try:
                    opts = json.loads(body.decode("utf-8") or "{}")
                except Exception:
                    opts = {}
                with state.lock:
                    if state.upload_job["running"] or state.flash_job["running"]:
                        self._send_json(409, {"ok": False, "error": "已有上传或刷写任务正在执行"})
                        return
                    if not state.output_bytes or not state.output_info:
                        self._send_json(400, {"ok": False, "error": "请先导入并生成目标 GIF"})
                        return
                    data = state.output_bytes
                    info = dict(state.output_info)
                    state.cancel_event.clear()
                    state.upload_job = {
                        "running": True,
                        "stage": "starting",
                        "pct": 0.0,
                        "done_bytes": 0,
                        "total_bytes": len(data),
                        "kbps": 0.0,
                        "detail": "正在准备通道...",
                        "error": None,
                        "success": False,
                        "logs": [f"[开始] 准备写入 {len(data):,} B (Sum16=0x{info['sum16']:04X})..."],
                    }

                def _worker():
                    def _prog(stage, pct, done_b, total_b, kbps, detail):
                        with state.lock:
                            state.upload_job["stage"] = stage
                            state.upload_job["pct"] = pct
                            state.upload_job["done_bytes"] = done_b
                            state.upload_job["total_bytes"] = total_b
                            state.upload_job["kbps"] = kbps
                            state.upload_job["detail"] = detail

                    def _log(msg):
                        with state.lock:
                            state.upload_job["logs"].append(msg)

                    try:
                        k360.upload_bytes_to_k360(
                            data,
                            info=info,
                            stop_service=bool(opts.get("stop_service", False)),
                            no_switch=bool(opts.get("no_switch", False)),
                            erase_ms_per_block=int(opts.get("erase_ms_per_block", 350)),
                            pace_ms=float(opts.get("pace_ms", 0.0)),
                            progress_cb=_prog,
                            log_cb=_log,
                            cancel_event=state.cancel_event,
                        )
                        with state.lock:
                            state.upload_job["running"] = False
                            state.upload_job["success"] = True
                            state.upload_job["pct"] = 100.0
                    except Exception as exc:
                        with state.lock:
                            state.upload_job["running"] = False
                            state.upload_job["success"] = False
                            state.upload_job["error"] = str(exc)

                threading.Thread(target=_worker, daemon=True).start()
                self._send_json(200, {"ok": True})
                return

            if path == "/api/upload-cancel":
                state.cancel_event.set()
                self._send_json(200, {"ok": True})
                return

            self.send_error(404)

    return K360GuiHandler


def preload_file(state: AppState, file_path: str):
    abs_p = os.path.abspath(file_path)
    if not os.path.isfile(abs_p):
        return
    base = os.path.basename(abs_p)
    ext = os.path.splitext(base)[1].lower()
    if ext not in IMAGE_EXTS and ext not in VIDEO_EXTS:
        return
    dst = os.path.join(state.temp_dir, "src" + ext)
    shutil.copy2(abs_p, dst)
    sinfo = inspect_source_file(dst, base, state.ffmpeg_exe)
    out_bytes, out_info, prev_bytes, prev_mime = render_k360_payload(
        dst, sinfo, {"mode": "raw" if ext == ".k360s" else "k360s", "orientation": "portrait", "colors": 256, "dither": "none"}, state.ffmpeg_exe
    )
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.splitext(base)[0]) or "k360_custom"
    ext_out = ".k360s" if out_bytes[:4] == b"K360" else (".bmp" if out_bytes[:2] == b"BM" else ".gif")
    with state.lock:
        state.source_path = dst
        state.source_name = base
        state.source_info = sinfo
        state.output_bytes = out_bytes
        state.output_info = out_info
        state.preview_bytes = prev_bytes
        state.preview_mime = prev_mime
        state.output_name = f"{stem}_k360{ext_out}"
        state.output_version = 1


def main():
    ap = argparse.ArgumentParser(description="MSI K360 Desktop GUI Uploader (Phase 5 10 MB)")
    ap.add_argument("--port", type=int, default=0, help="Local loopback port (0 = auto ephemeral)")
    ap.add_argument("--no-browser", action="store_true", help="Headless server mode without launching window")
    ap.add_argument("--browser-tab", action="store_true", help="Open in default browser tab instead of Edge app window")
    ap.add_argument("--file", type=str, help="Optional initial media file to preload")
    args = ap.parse_args()

    state = AppState()
    if args.file:
        preload_file(state, args.file)

    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(state))
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"

    if args.no_browser:
        if sys.stdout is not None:
            print(json.dumps({"url": url, "port": port, "token": state.token}), flush=True)

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    app_proc = None
    try:
        if not args.no_browser:
            browser_exe = None if args.browser_tab else find_app_browser()
            if browser_exe:
                profile_dir = os.path.join(state.temp_dir, "edge_profile")
                cmd = [
                    browser_exe,
                    f"--app={url}",
                    "--window-size=1140,800",
                    f"--user-data-dir={profile_dir}",
                    "--no-first-run",
                    "--no-default-browser-check",
                ]
                app_proc = subprocess.Popen(cmd)
            else:
                webbrowser.open(url)

        t_start = time.time()
        while not state.shutdown_event.is_set():
            time.sleep(0.4)
            if args.no_browser:
                continue
            with state.lock:
                connected = state.ui_connected
                hb_age = time.time() - state.last_heartbeat
                busy = state.upload_job["running"] or state.flash_job["running"] or (state.active_ops > 0)
            if busy:
                continue
            if not connected and (time.time() - t_start) > 120.0:
                break
            if connected and hb_age > 60.0:
                break
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        state.cleanup()


if __name__ == "__main__":
    main()
