#!/usr/bin/env python3
"""K360S v1 LZW-Free / Dirty-Rect Delta Stream Codec & Auditor for Phase 8 Firmware.

Binary layout (little-endian, stored at 0x08400004 after 4-byte Flash length prefix):
  Header (32 B):
    +0  char[4]  magic = b"K360" (0x3036334B LE)
    +4  uint16   version = 1
    +6  uint16   flags (bit 0: 0=portrait 240x320, 1=landscape 320x240;
                        bit 1: 1=64 MHz 16-bit PDMA, 0=48 MHz 16-bit PDMA)
    +8  uint16   width  (1..320)
    +10 uint16   height (1..320)
    +12 uint16   frame_count (1..65535)
    +14 uint16   reserved0 = 0
    +16 uint32   frame_table_off (>= 32)
    +20 uint32[3] reserved = 0

  FrameDesc (16 B x frame_count at frame_table_off):
    +0  uint32   data_off
    +4  uint32   data_len
    +8  uint16   delay_ms (1..60000, 1 ms precision)
    +10 uint8    codec (0=RAW_RGB565, 1=PAL8, 2=RLE_RGB565, 3=RLE_PAL8)
    +11 uint8    rect_count (0..255; 0=hold frame)
    +12 uint32   reserved = 0
"""

import struct
from collections import deque
import numpy as np
from PIL import Image

K360S_MAGIC = b"K360"
K360S_VERSION = 1

CODEC_RAW_RGB565 = 0
CODEC_PAL8 = 1
CODEC_RLE_RGB565 = 2
CODEC_RLE_PAL8 = 3

CODEC_NAMES = {
    CODEC_RAW_RGB565: "RAW_RGB565",
    CODEC_PAL8: "PAL8",
    CODEC_RLE_RGB565: "RLE_RGB565",
    CODEC_RLE_PAL8: "RLE_PAL8",
}


def rgb_array_to_rgb565(arr_rgb: np.ndarray) -> np.ndarray:
    """Convert (H, W, 3) uint8 RGB array to (H, W) uint16 RGB565 matching SEGGER emWin rounding."""
    r = arr_rgb[..., 0].astype(np.uint32)
    g = arr_rgb[..., 1].astype(np.uint32)
    b = arr_rgb[..., 2].astype(np.uint32)
    r5 = (r * 31 + 127) // 255
    g6 = (g * 63 + 127) // 255
    b5 = (b * 31 + 127) // 255
    return ((r5 << 11) | (g6 << 5) | b5).astype(np.uint16)


def rgb565_to_rgb888_array(arr565: np.ndarray) -> np.ndarray:
    """Convert (H, W) uint16 RGB565 array to (H, W, 3) uint8 RGB array."""
    r5 = ((arr565 >> 11) & 0x1F).astype(np.uint8)
    g6 = ((arr565 >> 5) & 0x3F).astype(np.uint8)
    b5 = (arr565 & 0x1F).astype(np.uint8)
    r8 = (r5 << 3) | (r5 >> 2)
    g8 = (g6 << 2) | (g6 >> 4)
    b8 = (b5 << 3) | (b5 >> 2)
    return np.stack([r8, g8, b8], axis=-1)


def find_dirty_rects(
    prev_565: np.ndarray,
    cur_565: np.ndarray,
    *,
    tile: int = 16,
    tol: int = 0,
    max_rects: int = 24,
    merge_slack: int = 96,
):
    """Find compact list of (x, y, w, h) dirty rectangles between two RGB565 frames."""
    h, w = cur_565.shape
    if tol <= 0:
        diff = prev_565 != cur_565
    else:
        p = prev_565.astype(np.int16)
        c = cur_565.astype(np.int16)
        dr = np.abs(((p >> 11) & 0x1F) - ((c >> 11) & 0x1F))
        dg = np.abs(((p >> 5) & 0x3F) - ((c >> 5) & 0x3F))
        db = np.abs((p & 0x1F) - (c & 0x1F))
        diff = (dr > tol) | (dg > tol) | (db > tol)

    if not diff.any():
        return []

    gy = (h + tile - 1) // tile
    gx = (w + tile - 1) // tile
    grid = np.zeros((gy, gx), dtype=bool)
    for ty in range(gy):
        y0 = ty * tile
        y1 = min(h, y0 + tile)
        row_slice = diff[y0:y1, :]
        if not row_slice.any():
            continue
        for tx in range(gx):
            x0 = tx * tile
            x1 = min(w, x0 + tile)
            if row_slice[:, x0:x1].any():
                grid[ty, tx] = True

    visited = np.zeros_like(grid)
    rects = []
    for ty in range(gy):
        for tx in range(gx):
            if not grid[ty, tx] or visited[ty, tx]:
                continue
            q = deque([(ty, tx)])
            visited[ty, tx] = True
            min_ty = max_ty = ty
            min_tx = max_tx = tx
            while q:
                cy, cx = q.popleft()
                if cy < min_ty:
                    min_ty = cy
                if cy > max_ty:
                    max_ty = cy
                if cx < min_tx:
                    min_tx = cx
                if cx > max_tx:
                    max_tx = cx
                for ny, nx in ((cy - 1, cx), (cy + 1, cx), (cy, cx - 1), (cy, cx + 1)):
                    if 0 <= ny < gy and 0 <= nx < gx and grid[ny, nx] and not visited[ny, nx]:
                        visited[ny, nx] = True
                        q.append((ny, nx))
            ry0 = min_ty * tile
            ry1 = min(h, (max_ty + 1) * tile)
            rx0 = min_tx * tile
            rx1 = min(w, (max_tx + 1) * tile)
            sub = diff[ry0:ry1, rx0:rx1]
            ys, xs = np.nonzero(sub)
            if ys.size > 0:
                x0 = int(rx0 + xs.min())
                x1 = int(rx0 + xs.max()) + 1
                y0 = int(ry0 + ys.min())
                y1 = int(ry0 + ys.max()) + 1
                rects.append([x0, y0, x1, y1])

    # Greedy merge overlapping or low-overhead neighbor rects (also caps count <= max_rects)
    while len(rects) > 1:
        best_pair = None
        best_cost = None
        n = len(rects)
        for i in range(n):
            ax0, ay0, ax1, ay1 = rects[i]
            area_a = (ax1 - ax0) * (ay1 - ay0)
            for j in range(i + 1, n):
                bx0, by0, bx1, by1 = rects[j]
                area_b = (bx1 - bx0) * (by1 - by0)
                mx0 = ax0 if ax0 < bx0 else bx0
                my0 = ay0 if ay0 < by0 else by0
                mx1 = ax1 if ax1 > bx1 else bx1
                my1 = ay1 if ay1 > by1 else by1
                merged_area = (mx1 - mx0) * (my1 - my0)
                overhead = merged_area - (area_a + area_b)
                if best_cost is None or overhead < best_cost:
                    best_cost = overhead
                    best_pair = (i, j, [mx0, my0, mx1, my1])
        if best_pair is not None and (best_cost <= merge_slack or len(rects) > max_rects):
            i, j, merged = best_pair
            rects[i] = merged
            rects.pop(j)
        else:
            break

    rects.sort(key=lambda r: (r[1], r[0]))
    return [(x0, y0, x1 - x0, y1 - y0) for x0, y0, x1, y1 in rects]


def packbits8_encode(arr: np.ndarray) -> bytes:
    """PackBits-8 RLE encoder matching p8_k360s_draw_frame Codec 3."""
    flat = np.ascontiguousarray(arr, dtype=np.uint8).ravel()
    n = flat.size
    if n == 0:
        return b""
    if n == 1:
        return bytes((0, int(flat[0])))

    change_idx = np.flatnonzero(flat[1:] != flat[:-1]) + 1
    starts = np.empty(change_idx.size + 1, dtype=np.int64)
    starts[0] = 0
    starts[1:] = change_idx
    ends = np.empty_like(starts)
    ends[:-1] = change_idx
    ends[-1] = n
    lens = ends - starts
    vals = flat[starts]

    out = bytearray()
    lit = bytearray()

    def flush_lit():
        nonlocal lit
        if not lit:
            return
        mv = memoryview(lit)
        off = 0
        ln = len(lit)
        while off < ln:
            chunk = min(128, ln - off)
            out.append(chunk - 1)
            out.extend(mv[off : off + chunk])
            off += chunk
        lit = bytearray()

    for s, ln, v in zip(starts.tolist(), lens.tolist(), vals.tolist()):
        if ln >= 3:
            flush_lit()
            rem = ln
            while rem >= 2:
                chunk = min(129, rem)
                out.append(128 + (chunk - 2))
                out.append(v)
                rem -= chunk
            if rem == 1:
                lit.append(v)
        else:
            for _ in range(ln):
                lit.append(v)
                if len(lit) == 128:
                    flush_lit()
    flush_lit()
    return bytes(out)


def packbits16_encode(arr: np.ndarray) -> bytes:
    """PackBits-16 RLE encoder matching p8_k360s_draw_frame Codec 2 (LE uint16)."""
    flat = np.ascontiguousarray(arr, dtype="<u2").ravel()
    n = flat.size
    if n == 0:
        return b""
    raw_u16 = flat.tobytes()
    if n == 1:
        return b"\x00" + raw_u16

    change_idx = np.flatnonzero(flat[1:] != flat[:-1]) + 1
    starts = np.empty(change_idx.size + 1, dtype=np.int64)
    starts[0] = 0
    starts[1:] = change_idx
    ends = np.empty_like(starts)
    ends[:-1] = change_idx
    ends[-1] = n
    lens = ends - starts

    out = bytearray()
    lit_start = -1
    lit_count = 0

    def flush_lit():
        nonlocal lit_start, lit_count
        if lit_count == 0:
            return
        pos = lit_start
        rem = lit_count
        while rem > 0:
            chunk = min(128, rem)
            out.append(chunk - 1)
            out.extend(raw_u16[pos * 2 : (pos + chunk) * 2])
            pos += chunk
            rem -= chunk
        lit_start = -1
        lit_count = 0

    for s, ln in zip(starts.tolist(), lens.tolist()):
        if ln >= 2:
            flush_lit()
            px_bytes = raw_u16[s * 2 : s * 2 + 2]
            rem = ln
            while rem >= 2:
                chunk = min(129, rem)
                out.append(128 + (chunk - 2))
                out.extend(px_bytes)
                rem -= chunk
            if rem == 1:
                lit_start = s + ln - 1
                lit_count = 1
        else:
            if lit_count == 0:
                lit_start = s
                lit_count = 1
            elif lit_start + lit_count == s:
                lit_count += 1
                if lit_count == 128:
                    flush_lit()
            else:
                flush_lit()
                lit_start = s
                lit_count = 1
    flush_lit()
    return bytes(out)


def _encode_rgb565_payload(cur_565: np.ndarray, rects, force_codec=None):
    raw_parts = None
    rle_parts = None
    if force_codec in (None, CODEC_RAW_RGB565):
        buf = bytearray()
        for x, y, w, h in rects:
            buf.extend(struct.pack("<HHHH", x, y, w, h))
            sub = np.ascontiguousarray(cur_565[y : y + h, x : x + w], dtype="<u2")
            buf.extend(sub.tobytes())
        raw_parts = bytes(buf)
    if force_codec in (None, CODEC_RLE_RGB565):
        buf = bytearray()
        for x, y, w, h in rects:
            sub = cur_565[y : y + h, x : x + w]
            rle = packbits16_encode(sub)
            buf.extend(struct.pack("<HHHHI", x, y, w, h, len(rle)))
            buf.extend(rle)
        rle_parts = bytes(buf)

    if force_codec == CODEC_RAW_RGB565:
        return CODEC_RAW_RGB565, raw_parts
    if force_codec == CODEC_RLE_RGB565:
        return CODEC_RLE_RGB565, rle_parts
    if len(rle_parts) < len(raw_parts):
        return CODEC_RLE_RGB565, rle_parts
    return CODEC_RAW_RGB565, raw_parts


def _quantize_rgb_to_pal8(rgb_arr: np.ndarray, colors: int, dither: str):
    im = Image.fromarray(rgb_arr, mode="RGB")
    c = max(2, min(256, int(colors)))
    if dither == "floyd":
        q = im.quantize(colors=c, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG)
    else:
        q = im.quantize(colors=c, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
    pal_raw = q.getpalette() or [0] * 768
    idx8 = np.asarray(q, dtype=np.uint8)
    used_max = int(idx8.max()) + 1 if idx8.size > 0 else 1
    pal_cnt = max(1, min(256, used_max))
    pal_rgb = np.array(pal_raw[: pal_cnt * 3], dtype=np.uint8).reshape(pal_cnt, 3)
    pal_565 = rgb_array_to_rgb565(pal_rgb[:, None, :]).ravel()
    return pal_565, idx8


def _encode_pal8_payload(pal_565: np.ndarray, idx8: np.ndarray, rects, force_codec=None):
    pal_hdr = struct.pack("<HH", int(pal_565.size), 0) + np.ascontiguousarray(pal_565, dtype="<u2").tobytes()
    raw_parts = None
    rle_parts = None
    if force_codec in (None, CODEC_PAL8):
        buf = bytearray(pal_hdr)
        for x, y, w, h in rects:
            buf.extend(struct.pack("<HHHH", x, y, w, h))
            sub = np.ascontiguousarray(idx8[y : y + h, x : x + w], dtype=np.uint8)
            buf.extend(sub.tobytes())
        raw_parts = bytes(buf)
    if force_codec in (None, CODEC_RLE_PAL8):
        buf = bytearray(pal_hdr)
        for x, y, w, h in rects:
            sub = idx8[y : y + h, x : x + w]
            rle = packbits8_encode(sub)
            buf.extend(struct.pack("<HHHHI", x, y, w, h, len(rle)))
            buf.extend(rle)
        rle_parts = bytes(buf)

    if force_codec == CODEC_PAL8:
        return CODEC_PAL8, raw_parts
    if force_codec == CODEC_RLE_PAL8:
        return CODEC_RLE_PAL8, rle_parts
    if len(rle_parts) < len(raw_parts):
        return CODEC_RLE_PAL8, rle_parts
    return CODEC_PAL8, raw_parts


def encode_k360s(
    rgb_frames,
    delays_ms,
    *,
    pixel_mode: str = "pal8",
    delta: bool = True,
    tol: int = 1,
    use_64mhz: bool = True,
    colors: int = 256,
    dither: str = "none",
    force_codec=None,
    max_rects: int = 24,
):
    """Encode RGB frames (PIL Images or (H,W,3) uint8 arrays) into K360S v1 bytes."""
    if not rgb_frames:
        raise ValueError("No frames provided for K360S encoding")
    if len(rgb_frames) != len(delays_ms):
        raise ValueError("rgb_frames and delays_ms length mismatch")
    if len(rgb_frames) > 65535:
        raise ValueError("K360S v1 supports at most 65535 frames")

    first = np.asarray(rgb_frames[0], dtype=np.uint8)
    if first.ndim != 3 or first.shape[2] != 3:
        raise ValueError(f"Expected (H, W, 3) RGB frame, got {first.shape}")
    h, w, _ = first.shape
    if w <= 0 or w > 320 or h <= 0 or h > 320:
        raise ValueError(f"Dimensions {w}x{h} exceed 320x320 K360 LCD limit")

    n_frames = len(rgb_frames)
    flags = (1 if w > h else 0) | (2 if use_64mhz else 0)
    frame_table_off = 32
    payload_cursor = frame_table_off + n_frames * 16

    frame_descs = []
    payload_blobs = []
    prev_565 = None
    total_rect_pixels = 0
    total_rects = 0
    codec_hist = {}

    for fi in range(n_frames):
        rgb = np.asarray(rgb_frames[fi], dtype=np.uint8)
        if rgb.shape != (h, w, 3):
            raise ValueError(f"Frame #{fi} shape {rgb.shape} != {(h, w, 3)}")
        delay_ms = max(1, min(60000, int(round(delays_ms[fi]))))

        use_rgb565 = (force_codec in (CODEC_RAW_RGB565, CODEC_RLE_RGB565)) or (
            force_codec is None and pixel_mode == "rgb565"
        )

        cur_src_565 = rgb_array_to_rgb565(rgb)
        if fi == 0 or not delta or prev_565 is None:
            rects = [(0, 0, w, h)]
        else:
            rects = find_dirty_rects(prev_565, cur_src_565, tile=16, tol=tol, max_rects=max_rects)

        if not rects:
            if force_codec is not None:
                codec = force_codec
            else:
                codec = CODEC_RAW_RGB565 if use_rgb565 else CODEC_RLE_PAL8
            blob = b""
        elif use_rgb565:
            codec, blob = _encode_rgb565_payload(cur_src_565, rects, force_codec=force_codec)
            if prev_565 is None:
                prev_565 = cur_src_565.copy()
            else:
                for rx, ry, rw, rh in rects:
                    prev_565[ry : ry + rh, rx : rx + rw] = cur_src_565[ry : ry + rh, rx : rx + rw]
        else:
            pal_565, idx8 = _quantize_rgb_to_pal8(rgb, colors=colors, dither=dither)
            codec, blob = _encode_pal8_payload(pal_565, idx8, rects, force_codec=force_codec)
            if prev_565 is None:
                prev_565 = cur_src_565.copy()
            else:
                for rx, ry, rw, rh in rects:
                    prev_565[ry : ry + rh, rx : rx + rw] = cur_src_565[ry : ry + rh, rx : rx + rw]

        rect_px = sum(rw * rh for _, _, rw, rh in rects)
        total_rect_pixels += rect_px
        total_rects += len(rects)
        codec_hist[CODEC_NAMES[codec]] = codec_hist.get(CODEC_NAMES[codec], 0) + 1

        frame_descs.append(
            struct.pack("<IIHBBI", payload_cursor, len(blob), delay_ms, codec, len(rects), 0)
        )
        payload_blobs.append(blob)
        payload_cursor += len(blob)

    header = struct.pack(
        "<4sHHHHHHIIII",
        K360S_MAGIC,
        K360S_VERSION,
        flags,
        w,
        h,
        n_frames,
        0,
        frame_table_off,
        0,
        0,
        0,
    )
    out = header + b"".join(frame_descs) + b"".join(payload_blobs)
    avg_dirty_ratio = (total_rect_pixels / float(n_frames * w * h)) if n_frames > 0 else 1.0
    stats = {
        "width": w,
        "height": h,
        "frames": n_frames,
        "size": len(out),
        "flags": flags,
        "use_64mhz": bool(flags & 2),
        "total_rects": total_rects,
        "avg_rects_per_frame": round(total_rects / n_frames, 2),
        "avg_dirty_ratio": round(avg_dirty_ratio, 4),
        "avg_dirty_pct": round(avg_dirty_ratio * 100.0, 1),
        "codec_hist": codec_hist,
    }
    return out, stats


def decode_k360s_reference(data: bytes):
    """Independent reference decoder for K360S v1 (returns hdr, list of flat u16 FB lists, frame_descs)."""
    if len(data) < 32:
        raise ValueError("K360S file too short (< 32 B)")
    magic, ver, flags, w, h, fcount, _r0, ftab_off, _r1, _r2, _r3 = struct.unpack_from(
        "<4sHHHHHHIIII", data, 0
    )
    if magic != K360S_MAGIC:
        raise ValueError(f"Bad K360S magic: {magic!r}")
    if ver != K360S_VERSION:
        raise ValueError(f"Unsupported K360S version: {ver}")
    if w == 0 or w > 320 or h == 0 or h > 320 or fcount == 0:
        raise ValueError(f"Invalid K360S header dims/frames: {w}x{h} frames={fcount}")
    if ftab_off < 32 or ftab_off + fcount * 16 > len(data):
        raise ValueError("K360S frame table out of bounds")

    hdr = {
        "version": ver,
        "flags": flags,
        "width": w,
        "height": h,
        "frames": fcount,
        "frame_table_off": ftab_off,
        "use_64mhz": bool(flags & 2),
        "landscape": bool(flags & 1),
    }

    fb = np.zeros((h, w), dtype=np.uint16)
    frames_out = []
    descs = []

    for fi in range(fcount):
        data_off, data_len, delay_ms, codec, rect_count, _res = struct.unpack_from(
            "<IIHBBI", data, ftab_off + fi * 16
        )
        descs.append(
            {
                "index": fi,
                "data_off": data_off,
                "data_len": data_len,
                "delay_ms": delay_ms,
                "codec": codec,
                "rect_count": rect_count,
            }
        )
        if rect_count == 0:
            frames_out.append(fb.ravel().tolist())
            continue
        if data_off + data_len > len(data):
            raise ValueError(f"Frame #{fi} payload out of bounds")
        pos = data_off
        end = data_off + data_len

        pal = None
        if codec in (CODEC_PAL8, CODEC_RLE_PAL8):
            if pos + 4 > end:
                raise ValueError(f"Frame #{fi} truncated palette header")
            pal_cnt, _pad = struct.unpack_from("<HH", data, pos)
            pos += 4
            if pal_cnt == 0 or pal_cnt > 256 or pos + pal_cnt * 2 > end:
                raise ValueError(f"Frame #{fi} invalid palette count {pal_cnt}")
            pal = np.frombuffer(data, dtype="<u2", count=pal_cnt, offset=pos)
            pos += pal_cnt * 2

        for _r in range(rect_count):
            if pos + 8 > end:
                raise ValueError(f"Frame #{fi} truncated rect header")
            rx, ry, rw, rh = struct.unpack_from("<HHHH", data, pos)
            pos += 8
            if rw == 0 or rh == 0 or rx + rw > w or ry + rh > h:
                raise ValueError(f"Frame #{fi} rect OOB: {(rx, ry, rw, rh)}")
            npix = rw * rh
            if codec == CODEC_RAW_RGB565:
                if pos + npix * 2 > end:
                    raise ValueError(f"Frame #{fi} truncated RAW_RGB565 rect")
                px = np.frombuffer(data, dtype="<u2", count=npix, offset=pos).reshape(rh, rw)
                pos += npix * 2
                fb[ry : ry + rh, rx : rx + rw] = px
            elif codec == CODEC_PAL8:
                if pos + npix > end:
                    raise ValueError(f"Frame #{fi} truncated PAL8 rect")
                idx = np.frombuffer(data, dtype=np.uint8, count=npix, offset=pos).reshape(rh, rw)
                pos += npix
                fb[ry : ry + rh, rx : rx + rw] = pal[idx]
            elif codec == CODEC_RLE_RGB565:
                if pos + 4 > end:
                    raise ValueError(f"Frame #{fi} truncated RLE16 len")
                rle_len = struct.unpack_from("<I", data, pos)[0]
                pos += 4
                if pos + rle_len > end:
                    raise ValueError(f"Frame #{fi} truncated RLE16 stream")
                rp = pos
                r_end = pos + rle_len
                out_px = np.empty(npix, dtype=np.uint16)
                op = 0
                while op < npix:
                    if rp >= r_end:
                        raise ValueError(f"Frame #{fi} RLE16 underflow")
                    ctrl = data[rp]
                    rp += 1
                    if ctrl < 128:
                        run = ctrl + 1
                        if rp + run * 2 > r_end or op + run > npix:
                            raise ValueError(f"Frame #{fi} RLE16 literal overflow")
                        out_px[op : op + run] = np.frombuffer(data, dtype="<u2", count=run, offset=rp)
                        rp += run * 2
                        op += run
                    else:
                        run = (ctrl - 128) + 2
                        if rp + 2 > r_end or op + run > npix:
                            raise ValueError(f"Frame #{fi} RLE16 repeat overflow")
                        val = struct.unpack_from("<H", data, rp)[0]
                        rp += 2
                        out_px[op : op + run] = val
                        op += run
                fb[ry : ry + rh, rx : rx + rw] = out_px.reshape(rh, rw)
                pos = r_end
            elif codec == CODEC_RLE_PAL8:
                if pos + 4 > end:
                    raise ValueError(f"Frame #{fi} truncated RLE8 len")
                rle_len = struct.unpack_from("<I", data, pos)[0]
                pos += 4
                if pos + rle_len > end:
                    raise ValueError(f"Frame #{fi} truncated RLE8 stream")
                rp = pos
                r_end = pos + rle_len
                out_idx = np.empty(npix, dtype=np.uint8)
                op = 0
                while op < npix:
                    if rp >= r_end:
                        raise ValueError(f"Frame #{fi} RLE8 underflow")
                    ctrl = data[rp]
                    rp += 1
                    if ctrl < 128:
                        run = ctrl + 1
                        if rp + run > r_end or op + run > npix:
                            raise ValueError(f"Frame #{fi} RLE8 literal overflow")
                        out_idx[op : op + run] = np.frombuffer(data, dtype=np.uint8, count=run, offset=rp)
                        rp += run
                        op += run
                    else:
                        run = (ctrl - 128) + 2
                        if rp + 1 > r_end or op + run > npix:
                            raise ValueError(f"Frame #{fi} RLE8 repeat overflow")
                        val = data[rp]
                        rp += 1
                        out_idx[op : op + run] = val
                        op += run
                fb[ry : ry + rh, rx : rx + rw] = pal[out_idx].reshape(rh, rw)
                pos = r_end
            else:
                raise ValueError(f"Unknown K360S codec: {codec}")

        frames_out.append(fb.ravel().tolist())

    return hdr, frames_out, descs


def audit_k360s_bytes(data: bytes) -> dict:
    """Validate and summarize a K360S v1 binary file (compatible with k360_upload_gif.audit_media_bytes)."""
    sz = len(data)
    if sz < 32:
        raise ValueError(f"K360S file too small ({sz} bytes)")
    magic, ver, flags, w, h, fcount, _r0, ftab_off, _r1, _r2, _r3 = struct.unpack_from(
        "<4sHHHHHHIIII", data, 0
    )
    if magic != K360S_MAGIC:
        raise ValueError(f"Invalid K360S magic: {magic!r}")
    if ver != K360S_VERSION:
        raise ValueError(f"Unsupported K360S version: {ver}")
    if w == 0 or w > 320 or h == 0 or h > 320 or fcount == 0:
        raise ValueError(f"Invalid K360S dimensions/frames: {w}x{h} frames={fcount}")
    if ftab_off < 32 or ftab_off + fcount * 16 > sz:
        raise ValueError("K360S frame table out of bounds")

    delays = []
    total_rects = 0
    total_rect_px = 0
    codec_hist = {}
    for fi in range(fcount):
        data_off, data_len, delay_ms, codec, rect_count, _res = struct.unpack_from(
            "<IIHBBI", data, ftab_off + fi * 16
        )
        if codec not in CODEC_NAMES:
            raise ValueError(f"Frame #{fi} invalid codec {codec}")
        if data_off + data_len > sz:
            raise ValueError(f"Frame #{fi} payload out of bounds")
        delays.append(max(1, delay_ms))
        total_rects += rect_count
        codec_hist[CODEC_NAMES[codec]] = codec_hist.get(CODEC_NAMES[codec], 0) + 1
        if rect_count > 0:
            pos = data_off
            end = data_off + data_len
            if codec in (CODEC_PAL8, CODEC_RLE_PAL8):
                if pos + 4 > end:
                    raise ValueError(f"Frame #{fi} truncated palette header")
                pal_cnt = struct.unpack_from("<H", data, pos)[0]
                pos += 4 + pal_cnt * 2
            for _r in range(rect_count):
                if pos + 8 > end:
                    raise ValueError(f"Frame #{fi} truncated rect header")
                rx, ry, rw, rh = struct.unpack_from("<HHHH", data, pos)
                pos += 8
                total_rect_px += rw * rh
                if codec == CODEC_RAW_RGB565:
                    pos += rw * rh * 2
                elif codec == CODEC_PAL8:
                    pos += rw * rh
                else:
                    if pos + 4 > end:
                        raise ValueError(f"Frame #{fi} truncated RLE length")
                    rle_len = struct.unpack_from("<I", data, pos)[0]
                    pos += 4 + rle_len
                if pos > end:
                    raise ValueError(f"Frame #{fi} rect data overflow")

    avg_delay = sum(delays) / len(delays) if delays else 40.0
    est_fps = round(1000.0 / avg_delay, 2) if avg_delay > 0 else 0.0
    avg_dirty_pct = round((total_rect_px / float(fcount * w * h)) * 100.0, 1) if fcount > 0 else 100.0

    return {
        "size": sz,
        "sum16": sum(data) & 0xFFFF,
        "kind": "K360S",
        "version": ver,
        "flags": flags,
        "use_64mhz": bool(flags & 2),
        "width": w,
        "height": h,
        "frames": fcount,
        "has_transparency": False,
        "delays_ms": delays,
        "avg_delay_ms": round(avg_delay, 1),
        "est_fps": est_fps,
        "total_rects": total_rects,
        "avg_dirty_pct": avg_dirty_pct,
        "codec_hist": codec_hist,
    }
