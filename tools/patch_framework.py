#!/usr/bin/env python3
"""Declarative Thumb-2 patch compiler and static binary auditor for K360 LCLCD firmware."""

import hashlib
import os
import struct
import subprocess
import tempfile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

STOCK_PATH = "/root/k360-fw-patch/stock/MS_B130_LCLCD_v0005_20210617_woCKS.bin"
STOCK_LEN = 184188
STOCK_SUM16 = 0xFBC9
STOCK_SHA256 = "eee6650d77f27488cdade01d162dfcb5d78e76505ff15bea7a3feb637d6ff9de"
APROM_MAX_SIZE = 0x80000  # 512 KB

FROZEN_SAFETY_RANGES = [
    ("SystemInit", 0x085D8, 0x0865A),
    ("SYS_Init", 0x0F360, 0x0F3F2),
    ("UART_Cmd_And_LDROM_ISP", 0x08B04, 0x095B0),
    ("CPU_Reset_Helper", 0x07E08, 0x07E3E),
]


def load_stock(path=STOCK_PATH):
    with open(path, "rb") as f:
        data = f.read()
    assert len(data) == STOCK_LEN, f"Stock len {len(data)} != {STOCK_LEN}"
    s16 = sum(data) & 0xFFFF
    assert s16 == STOCK_SUM16, f"Stock sum16 0x{s16:04X} != 0x{STOCK_SUM16:04X}"
    sha = hashlib.sha256(data).hexdigest()
    assert sha == STOCK_SHA256, f"Stock sha256 {sha} != {STOCK_SHA256}"
    return data


def _verify_branch_roundtrip(enc_bytes, src_addr, dst_addr, expected_mnemonic):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    insns = list(md.disasm(enc_bytes, src_addr))
    assert len(insns) == 1, f"Failed to disassemble encoded branch at 0x{src_addr:05X}"
    ins = insns[0]
    assert ins.mnemonic == expected_mnemonic, (
        f"Expected {expected_mnemonic}, got {ins.mnemonic} {ins.op_str}"
    )
    tgt = int(ins.op_str.lstrip("#"), 0)
    assert tgt == dst_addr, f"Round-trip mismatch: got 0x{tgt:05X}, expected 0x{dst_addr:05X}"


def encode_thumb_b_w(src_addr, dst_addr):
    pc_val = src_addr + 4
    offset = dst_addr - pc_val
    assert (offset & 1) == 0, f"Unaligned B.W target 0x{dst_addr:05X}"
    assert -16777216 <= offset <= 16777214, f"B.W offset out of range: {offset}"
    s = (offset >> 24) & 1
    i1 = (offset >> 23) & 1
    i2 = (offset >> 22) & 1
    j1 = i1 ^ s ^ 1
    j2 = i2 ^ s ^ 1
    imm10 = (offset >> 12) & 0x3FF
    imm11 = (offset >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | imm11
    raw = struct.pack("<HH", hw1, hw2)
    _verify_branch_roundtrip(raw, src_addr, dst_addr, "b.w")
    return raw


def encode_thumb_bl(src_addr, dst_addr):
    pc_val = src_addr + 4
    offset = dst_addr - pc_val
    assert (offset & 1) == 0, f"Unaligned BL target 0x{dst_addr:05X}"
    assert -16777216 <= offset <= 16777214, f"BL offset out of range: {offset}"
    s = (offset >> 24) & 1
    i1 = (offset >> 23) & 1
    i2 = (offset >> 22) & 1
    j1 = i1 ^ s ^ 1
    j2 = i2 ^ s ^ 1
    imm10 = (offset >> 12) & 0x3FF
    imm11 = (offset >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    raw = struct.pack("<HH", hw1, hw2)
    _verify_branch_roundtrip(raw, src_addr, dst_addr, "bl")
    return raw


def compile_cave(sources, base_addr=0x0002D000, symbols=None, gcc="arm-none-eabi-gcc"):
    """Compile C and/or GNU ARM Thumb-2 assembly fragments placed at base_addr.

    sources: list of tuples (filename_with_ext, code_str)
    symbols: optional dict {sym_name: abs_addr}
    Returns: (raw_bytes, symbol_map_dict)
    """
    symbols = symbols or {}
    with tempfile.TemporaryDirectory(prefix="k360_cave_") as tmp:
        objs = []
        for idx, (fname, code) in enumerate(sources):
            src_path = os.path.join(tmp, fname)
            obj_path = os.path.join(tmp, f"obj_{idx}.o")
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(code)
            cmd = [
                gcc,
                "-mcpu=cortex-m4",
                "-mthumb",
                "-Os",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Werror",
                "-c",
                src_path,
                "-o",
                obj_path,
            ]
            subprocess.run(cmd, check=True)
            objs.append(obj_path)

        sym_lines = "\n".join(f"PROVIDE({k} = 0x{v:08X});" for k, v in sorted(symbols.items()))
        ld_path = os.path.join(tmp, "cave.ld")
        with open(ld_path, "w", encoding="utf-8") as f:
            f.write(
                f"""ENTRY(_start)
{sym_lines}
SECTIONS
{{
    . = 0x{base_addr:08X};
    .cave : {{
        KEEP(*(.text.entry))
        *(.text*)
        *(.rodata*)
        *(.data*)
        . = ALIGN(4);
    }}
    /DISCARD/ : {{ *(.ARM.exidx*) *(.comment) *(.note*) }}
}}
"""
            )
        elf_path = os.path.join(tmp, "cave.elf")
        bin_path = os.path.join(tmp, "cave.bin")
        link_cmd = [
            gcc,
            "-mcpu=cortex-m4",
            "-mthumb",
            "-nostdlib",
            "-Wl,-T," + ld_path,
            "-Wl,--gc-sections",
            *objs,
            "-o",
            elf_path,
        ]
        subprocess.run(link_cmd, check=True)

        # Fail if any .bss section slipped in without explicit initialization
        readelf_out = subprocess.check_output(["arm-none-eabi-size", elf_path], text=True)
        lines = [ln.strip() for ln in readelf_out.splitlines() if ln.strip()]
        if len(lines) >= 2:
            cols = lines[1].split()
            bss_sz = int(cols[2])
            assert bss_sz == 0, f"Unexpected non-zero .bss ({bss_sz} bytes) in cave ELF"

        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf_path, bin_path], check=True)
        with open(bin_path, "rb") as f:
            raw_bin = f.read()

        nm_out = subprocess.check_output(["arm-none-eabi-nm", "-n", elf_path], text=True)
        sym_map = {}
        for ln in nm_out.splitlines():
            parts = ln.split()
            if len(parts) >= 3:
                sym_map[parts[2]] = int(parts[0], 16)
        return raw_bin, sym_map


def apply_patch(stock_bytes, patches=None, cave_base=0x0002D000, cave_bytes=b""):
    """Return patched bytearray after asserting original bytes at every hook site."""
    patches = patches or []
    total_len = max(len(stock_bytes), cave_base + len(cave_bytes) if cave_bytes else len(stock_bytes))
    assert total_len <= APROM_MAX_SIZE, f"Patched size 0x{total_len:X} exceeds 512 KB"
    out = bytearray(stock_bytes)
    if total_len > len(out):
        out.extend(b"\xFF" * (total_len - len(out)))
    if cave_bytes:
        out[cave_base : cave_base + len(cave_bytes)] = cave_bytes
    for addr, expected_old, new_bytes, desc in patches:
        assert len(expected_old) == len(new_bytes), f"Length mismatch at {desc}"
        actual_old = bytes(stock_bytes[addr : addr + len(expected_old)])
        assert actual_old == expected_old, (
            f"Stock mismatch at {desc} (0x{addr:05X}): expected {expected_old.hex()}, got {actual_old.hex()}"
        )
        out[addr : addr + len(new_bytes)] = new_bytes
    return bytes(out)


def static_audit(stock_bytes, patched_bytes, allowed_ranges, verbose=True):
    """Audit patched firmware against frozen ranges and explicit allowed_ranges."""
    assert len(patched_bytes) <= APROM_MAX_SIZE, "Binary exceeds 512 KB APROM"
    sp, reset = struct.unpack_from("<II", patched_bytes, 0)
    assert sp == 0x20011558, f"Vector[0] SP modified: 0x{sp:08X}"
    assert reset == 0x00000231, f"Vector[1] Reset modified: 0x{reset:08X}"

    for name, s, e in FROZEN_SAFETY_RANGES:
        h_old = hashlib.sha256(stock_bytes[s:e]).hexdigest()
        h_new = hashlib.sha256(patched_bytes[s:e]).hexdigest()
        assert h_old == h_new, f"CRITICAL VIOLATION: Frozen region {name} (0x{s:05X}..0x{e:05X}) modified!"

    # Collect changed byte contiguous spans
    common = min(len(stock_bytes), len(patched_bytes))
    diffs = []
    in_span = False
    span_start = 0
    for i in range(common):
        if stock_bytes[i] != patched_bytes[i]:
            if not in_span:
                in_span = True
                span_start = i
        else:
            if in_span:
                diffs.append((span_start, i))
                in_span = False
    if in_span:
        diffs.append((span_start, common))
    if len(patched_bytes) > len(stock_bytes):
        diffs.append((len(stock_bytes), len(patched_bytes)))

    for s, e in diffs:
        ok = any(as_ <= s and e <= ae_ for as_, ae_ in allowed_ranges)
        assert ok, f"Unauthorized modification range 0x{s:05X}..0x{e:05X} not in allowed_ranges!"

    s16 = sum(patched_bytes) & 0xFFFF
    sha = hashlib.sha256(patched_bytes).hexdigest()
    if verbose:
        print(f"Static Audit PASSED: size={len(patched_bytes):,} B, sum16=0x{s16:04X}, sha256={sha[:16]}...")
        print(f"  Frozen safety regions intact ({len(FROZEN_SAFETY_RANGES)}/4 SHA-256 identical)")
        print(f"  Modified spans ({len(diffs)}): {[(hex(s), hex(e)) for s, e in diffs]}")
    return {"size": len(patched_bytes), "sum16": s16, "sha256": sha, "diffs": diffs}


def _self_test():
    stock = load_stock()
    static_audit(stock, stock, allowed_ranges=[])
    assert encode_thumb_bl(0x0819C, 0x037B4).hex() == "fbf70afb"
    b_bytes = encode_thumb_b_w(0x075A4, 0x2D000)

    c_src = """
    typedef unsigned int u32;
    __attribute__((section(".text.entry")))
    u32 dummy_add(u32 a, u32 b) {
        return a + b + 1;
    }
    """
    cave_bin, syms = compile_cave([("dummy.c", c_src)], base_addr=0x0002D000)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    ins_list = list(md.disasm(cave_bin, 0x0002D000))
    print(f"Dummy cave compiled ({len(cave_bin)} B), dummy_add=0x{syms['dummy_add']:05X}, insns={len(ins_list)}")
    for ins in ins_list:
        print(f"  0x{ins.address:05X}: {ins.mnemonic} {ins.op_str}")

    patched = apply_patch(stock, cave_base=0x0002D000, cave_bytes=cave_bin)
    static_audit(stock, patched, allowed_ranges=[(len(stock), 0x0002D000 + len(cave_bin))])
    print("SELF_TEST_ALL_PASSED")


if __name__ == "__main__":
    _self_test()
