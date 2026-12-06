#!/usr/bin/env python3
"""Unicorn ARM Cortex-M4 hardware-in-the-loop emulator for K360 LCLCD firmware."""

import hashlib
import json
import os
import struct
import time
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from PIL import Image
from unicorn import (
    Uc,
    UC_ARCH_ARM,
    UC_MODE_THUMB,
    UC_MODE_MCLASS,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_INTR,
)
from unicorn import arm_const as _uc_arm_const
from unicorn.arm_const import (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_XPSR,
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_CPU_ARM_CORTEX_M4,
)

STOCK_LCD_PATH = "/root/k360-fw-patch/stock/MS_B130_LCLCD_v0005_20210617_woCKS.bin"
STOCK_FLASH_PATH = "/root/k360-fw-patch/stock/MS_B130_SPIFLASH_v0005_20210617.bin"
DEFAULT_GIF_PATH = "/root/k360-fw-patch/test_gifs/pet_msi_plan_a_v3.gif"
_UC_PRIMASK_REG = getattr(_uc_arm_const, "UC_ARM_REG_PRIMASK", None)


def rgb565_to_rgb888(val, bgr=False):
    r5 = (val >> 11) & 0x1F
    g6 = (val >> 5) & 0x3F
    b5 = val & 0x1F
    r8 = (r5 << 3) | (r5 >> 2)
    g8 = (g6 << 2) | (g6 >> 4)
    b8 = (b5 << 3) | (b5 >> 2)
    return (b8, g8, r8) if bgr else (r8, g8, b8)


def rgb888_to_rgb565(r, g, b):
    # Matches SEGGER emWin Color2Index_565 rounded quantization
    r5 = (r * 31 + 127) // 255
    g6 = (g * 63 + 127) // 255
    b5 = (b * 31 + 127) // 255
    return (r5 << 11) | (g6 << 5) | b5


def decode_gif_reference_rgb888(gif_path, canvas_w=240, canvas_h=320):
    """Independent GIF frame decoder returning per-frame RGB888 pixel tuples."""
    im = Image.open(gif_path)
    n_frames = getattr(im, "n_frames", 1)
    frames_rgb = []
    for i in range(n_frames):
        im.seek(i)
        rgb_img = im.convert("RGB")
        if rgb_img.size != (canvas_w, canvas_h):
            rgb_img = rgb_img.resize((canvas_w, canvas_h))
        raw = rgb_img.tobytes()
        frames_rgb.append([(raw[k], raw[k + 1], raw[k + 2]) for k in range(0, len(raw), 3)])
    return frames_rgb


class K360Emulator:
    def __init__(
        self,
        fw_bytes,
        spiflash_bytes=None,
        custom_gif_bytes=None,
        rststs_init=0x00000001,
        capture_uart=False,
        wdt_timeout_insns=None,
        simulate_spi2_fifo=False,
        spi2_insns_per_byte=24,
        tmr1_period_insns=None,
        dynamic_spi2_clock=False,
        include_suspitv=False,
        simulate_tmr1_sync_delay=False,
        tmr1_sync_insns=40,
    ):
        self.fw_bytes = fw_bytes
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS, cpu=UC_CPU_ARM_CORTEX_M4)

        # 1. APROM (512 KB at 0x00000000)
        aprom = bytearray(b"\xFF" * 0x80000)
        aprom[: len(fw_bytes)] = fw_bytes
        s16 = sum(fw_bytes) & 0xFFFF
        struct.pack_into("<I", aprom, 0x7FFFC, s16)
        self.uc.mem_map(0x00000000, 0x80000, UC_PROT_READ | UC_PROT_ALL)
        self.uc.mem_write(0x00000000, bytes(aprom))

        # 2. SPIM External SPI Flash (16 MB at 0x08000000) + Backing / Stale Cache Shadow
        self.uc.mem_map(0x08000000, 0x01000000, UC_PROT_READ)
        self.spiflash_backing = bytearray(b"\xFF" * 0x01000000)
        self.stale_ranges = []
        if spiflash_bytes:
            self.spiflash_backing[: len(spiflash_bytes)] = spiflash_bytes
            self.uc.mem_write(0x08000000, spiflash_bytes)
        if custom_gif_bytes is not None:
            self.load_custom_gif(custom_gif_bytes)

        # 3. SRAM (160 KB at 0x20000000)
        self.uc.mem_map(0x20000000, 0x28000, UC_PROT_ALL)

        # 4. Peripherals MMIO (1 MB at 0x40000000) + SCS (64 KB at 0xE0000000)
        self.uc.mem_map(0x40000000, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_map(0xE0000000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)

        # Enable FPU cleanly in Unicorn CPACR + FPEXC (M4F SystemInit also writes 0xE000ED88)
        cpacr = self.uc.reg_read(UC_ARM_REG_C1_C0_2)
        self.uc.reg_write(UC_ARM_REG_C1_C0_2, cpacr | (0xF << 20))
        self.uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

        # Hardware state
        self.rststs = rststs_init
        self.reg_unlock_step = 0
        self.reg_unlocked = False
        self.apbclk0 = 0
        self.clksel1 = 0
        self.cpu_reset_count = 0
        self.sysresetreq_count = 0
        self.ldrom_boot_requested = False
        self.wdt_enabled_at_ldrom_entry = None
        self.fmc_ispctl = 0
        self.fmc_ispaddr = 0
        self.fmc_ispdat = 0
        self.fmc_ispcmd = 0
        self.spim_ctl0 = 0
        self.cdinval_count = 0
        self.pending_spim_flush = False
        self.wdt_ctl = 0
        self.wdt_altctl = 0
        self.wdt_enabled = False
        self.wdt_rsten = False
        self.wdt_toutsel = 0
        self.wdt_reset_count = 0
        self.wdt_ticks_since_kick = 0
        self.wdt_timeout_insns = wdt_timeout_insns
        self.wdt_timed_out = False
        self.capture_uart = capture_uart
        self.printf_logs = []

        # LCD / SPI2 state
        self.dc_pin = 1
        self.cs_pin = 1
        self.spi2_ctl = 0x00000800  # DWIDTH=8
        self.lcd_cmd = None
        self.cmd_args = []
        self.madctl = 0x00
        self.colmod = 0x55
        self.lcd_cmds_seen = []
        self.win_x0 = 0
        self.win_y0 = 0
        self.win_x1 = 239
        self.win_y1 = 319
        self.win_x = 0
        self.win_y = 0
        self.fb = [0] * (240 * 320)  # RGB565 ints
        self.ramwr_byte_buf = bytearray()

        # Instrumentation counters & Phase 3 accurate SPI2 FIFO / TMR1 simulation
        self.simulate_spi2_fifo = simulate_spi2_fifo
        self.spi2_insns_per_byte = spi2_insns_per_byte
        self.dynamic_spi2_clock = dynamic_spi2_clock
        self.include_suspitv = include_suspitv
        self.tmr1_period_insns = tmr1_period_insns
        self._tmr1_insn_accum = 0
        self.spi2_fifoctl = 0
        self.spi2_tx_fifo_level = 0
        self.spi2_rx_fifo_level = 0
        self.spi2_rxovif = False
        self.spi2_next_drain_insn = 0
        self.freeze_spi2_busy = False
        self.spi2_tx_bytes = 0
        self.busy_polls = 0
        self.spi2_txfull_waits = 0
        self.spi2_busy_waits = 0
        self.spi2_rxfbclr_count = 0
        self.spi2_rxovif_clears = 0
        self.tmr1_ticks = 0
        self.ramwr_pixels = 0
        self.set_window_calls = 0
        self.insn_count = 0
        self.fault_events = []
        self.erased_blocks = []
        self.flash_writes = []
        self._flash_stub_hooks = []

        # Phase 6 M481 PDMA + SPI2->PDMACTL hardware model
        self.ahbclk = 0
        self.spi2_pdmactl = 0
        self.pdma_chctl = 0
        self.pdma_reqsel = [0] * 4
        self.pdma_tdsts = 0
        self.pdma_abtsts = 0
        self.pdma_dsct = [{"ctl": 0, "sa": 0, "da": 0, "next": 0} for _ in range(16)]
        self.pdma_active_ch0 = False
        self.pdma_ch0_sa = 0
        self.pdma_ch0_rem = 0
        self.pdma_ch0_width_bytes = 1
        self.pdma_xfers = 0
        self.pdma_bytes = 0
        self.freeze_pdma = False

        # Phase 7 dynamic SPI2 clock & 16-bit word telemetry
        self.clksel2 = 0x00000800  # SPI2SEL = PCLK1 (96 MHz)
        self.spi2_clkdiv = 1       # 96 MHz / (1 + 1) = 48 MHz
        self.spi2_clock_switches = 0
        self.spi2_oc64_bytes = 0
        self.spi2_16bit_words = 0
        self.spi2_min_clkdiv_seen = 0x1FF
        self.spi2_max_hz_seen = 0

        # Phase 8 TIMER1->INTSTS (12 MHz HIRC <-> 96 MHz APB0) synchronizer model
        self.simulate_tmr1_sync_delay = simulate_tmr1_sync_delay
        self.tmr1_sync_insns = tmr1_sync_insns
        self.tmr1_tif = 0
        self.tmr1_clear_at_insn = None
        self.tmr1_isr_entries = 0
        self.tmr1_tail_chains = 0

        self._install_hooks()

    def _update_tmr1_tif(self):
        if self.tmr1_clear_at_insn is not None and self.insn_count >= self.tmr1_clear_at_insn:
            self.tmr1_tif = 0
            self.tmr1_clear_at_insn = None

    def _spi2_current_hz(self):
        sel = (self.clksel2 >> 10) & 3
        if sel == 1:
            f_src = 192_000_000
        elif sel == 2:
            f_src = 96_000_000
        else:
            f_src = 12_000_000
        div = self.spi2_clkdiv & 0x1FF
        return f_src // (div + 1)

    def _spi2_insns_per_word(self):
        dwidth = (self.spi2_ctl >> 8) & 0x1F
        word_bytes = 2 if dwidth == 16 else 1
        if not self.dynamic_spi2_clock:
            return self.spi2_insns_per_byte * word_bytes
        f_spi = max(1, self._spi2_current_hz())
        bits = 16 if dwidth == 16 else 8
        sclk_per_word = bits + (0.5 if self.include_suspitv else 0.0)
        return max(1, int(round(192_000_000.0 * sclk_per_word / f_spi)))

    def _drain_spi2_fifo(self):
        if not self.simulate_spi2_fifo or self.freeze_spi2_busy or self.spi2_tx_fifo_level <= 0:
            return
        ipw = self._spi2_insns_per_word()
        if self.insn_count >= self.spi2_next_drain_insn:
            drained = 1 + (self.insn_count - self.spi2_next_drain_insn) // ipw
            if drained >= self.spi2_tx_fifo_level:
                self.spi2_tx_fifo_level = 0
            else:
                self.spi2_tx_fifo_level -= drained
                self.spi2_next_drain_insn += drained * ipw

    def _maybe_start_pdma_ch0(self):
        if self.pdma_active_ch0:
            return
        ctl = self.pdma_dsct[0]["ctl"]
        if (ctl & 3) == 1 and (self.spi2_pdmactl & 1) != 0:
            assert (self.ahbclk & 2) != 0, "PDMA started without CLK->AHBCLK PDMACKEN!"
            assert (self.pdma_chctl & 1) != 0, "PDMA ch0 started without PDMA->CHCTL bit 0!"
            assert (self.pdma_reqsel[0] & 0x7F) == 26, f"Expected PDMA_SPI2_TX (26), got {self.pdma_reqsel[0] & 0x7F}"
            assert self.pdma_dsct[0]["da"] == 0x40063020, f"Bad PDMA DA=0x{self.pdma_dsct[0]['da']:08X}"
            assert (self.spi2_ctl & 1) == 1, "PDMA ch0 started while SPI2 SPIEN==0!"
            assert self.cs_pin == 0, "PDMA ch0 started while CS==1!"
            assert self.dc_pin == 1, "PDMA ch0 started while DC==0!"
            assert (ctl & (3 << 8)) == 0, "Expected PDMA SAR_INC!"
            assert (ctl & (3 << 10)) == (3 << 10), "Expected PDMA DAR_FIX!"
            txwidth = (ctl >> 12) & 3
            assert txwidth in (0, 1), f"Expected PDMA WIDTH_8 or WIDTH_16, got {txwidth}"
            dwidth = (self.spi2_ctl >> 8) & 0x1F
            sa = self.pdma_dsct[0]["sa"]
            if txwidth == 1:
                assert dwidth == 16, f"PDMA WIDTH_16 requires SPI2 DWIDTH==16, got {dwidth}"
                assert (sa & 1) == 0, f"PDMA WIDTH_16 requires 2-byte aligned SA, got 0x{sa:08X}"
                self.pdma_ch0_width_bytes = 2
            else:
                assert dwidth == 8, f"PDMA WIDTH_8 requires SPI2 DWIDTH==8, got {dwidth}"
                self.pdma_ch0_width_bytes = 1
            assert (ctl & (1 << 2)) == (1 << 2), "Expected PDMA_REQ_SINGLE!"
            self.pdma_active_ch0 = True
            self.pdma_ch0_sa = sa
            self.pdma_ch0_rem = ((ctl >> 16) & 0xFFFF) + 1
            self.pdma_xfers += 1
            hz = self._spi2_current_hz()
            div = self.spi2_clkdiv & 0x1FF
            if div < self.spi2_min_clkdiv_seen:
                self.spi2_min_clkdiv_seen = div
            if hz > self.spi2_max_hz_seen:
                self.spi2_max_hz_seen = hz
            self._service_pdma()

    def _service_pdma(self):
        if not self.pdma_active_ch0 or (self.spi2_pdmactl & 1) == 0 or self.freeze_pdma:
            return
        hz = self._spi2_current_hz()
        wb = self.pdma_ch0_width_bytes
        if not self.simulate_spi2_fifo:
            if self.freeze_spi2_busy:
                return
            if self.pdma_ch0_rem > 0:
                data = bytes(self.uc.mem_read(self.pdma_ch0_sa, self.pdma_ch0_rem * wb))
                if wb == 2:
                    for off in range(0, len(data), 2):
                        val16 = struct.unpack_from("<H", data, off)[0]
                        if self.cs_pin == 0:
                            self._handle_spi2_byte((val16 >> 8) & 0xFF)
                            self._handle_spi2_byte(val16 & 0xFF)
                        self.spi2_16bit_words += 1
                        self.pdma_bytes += 2
                        if hz > 50_000_000:
                            self.spi2_oc64_bytes += 2
                else:
                    for b in data:
                        if self.cs_pin == 0:
                            self._handle_spi2_byte(b)
                        self.pdma_bytes += 1
                        if hz > 50_000_000:
                            self.spi2_oc64_bytes += 1
                self.pdma_ch0_sa += self.pdma_ch0_rem * wb
                self.pdma_ch0_rem = 0
            self.pdma_active_ch0 = False
            self.pdma_dsct[0]["ctl"] &= ~3
            self.pdma_tdsts |= 1
            return

        ipw = self._spi2_insns_per_word()
        while self.pdma_active_ch0 and (self.spi2_pdmactl & 1) and not self.freeze_pdma:
            self._drain_spi2_fifo()
            if self.freeze_spi2_busy or self.spi2_tx_fifo_level >= 8:
                break
            slots = min(8 - self.spi2_tx_fifo_level, self.pdma_ch0_rem)
            if slots > 0:
                chunk = bytes(self.uc.mem_read(self.pdma_ch0_sa, slots * wb))
                was_empty = (self.spi2_tx_fifo_level == 0)
                for idx in range(slots):
                    if was_empty:
                        self.spi2_next_drain_insn = self.insn_count + ipw
                        was_empty = False
                    self.spi2_tx_fifo_level += 1
                    if self.spi2_rx_fifo_level >= 8:
                        self.spi2_rxovif = True
                    else:
                        self.spi2_rx_fifo_level += 1
                    if wb == 2:
                        val16 = struct.unpack_from("<H", chunk, idx * 2)[0]
                        if self.cs_pin == 0:
                            self._handle_spi2_byte((val16 >> 8) & 0xFF)
                            self._handle_spi2_byte(val16 & 0xFF)
                        self.spi2_16bit_words += 1
                    else:
                        if self.cs_pin == 0:
                            self._handle_spi2_byte(chunk[idx])
                    self.pdma_bytes += wb
                    if hz > 50_000_000:
                        self.spi2_oc64_bytes += wb
                self.pdma_ch0_sa += slots * wb
                self.pdma_ch0_rem -= slots
            if self.pdma_ch0_rem == 0:
                self.pdma_active_ch0 = False
                self.pdma_dsct[0]["ctl"] &= ~3
                self.pdma_tdsts |= 1
                break

    def load_gif_at(self, flash_offset, gif_bytes):
        hdr = struct.pack("<I", len(gif_bytes))
        payload = hdr + gif_bytes
        self.spiflash_backing[flash_offset : flash_offset + len(payload)] = payload
        self.uc.mem_write(0x08000000 + flash_offset, payload)

    def load_custom_gif(self, gif_bytes):
        self.load_gif_at(0x00E00000, gif_bytes)

    def enable_spim_flash_write_stub(self):
        """Intercept SPIM_EraseBlock (0x075F8) and SPIM_IO_Write (0x07524) for end-to-end 0x00F3C tests."""
        if self._flash_stub_hooks:
            return

        def on_erase(uc, address, size, user_data):
            r0 = uc.reg_read(UC_ARM_REG_R0)
            r2 = uc.reg_read(UC_ARM_REG_R2) & 0xFF
            off = r0 & 0x00FFFFFF
            self.erased_blocks.append((0x08000000 + off, r2))
            if r2 == 0xD8 and off + 0x10000 <= len(self.spiflash_backing):
                blank = b"\xFF" * 0x10000
                self.spiflash_backing[off : off + 0x10000] = blank
                uc.mem_write(0x08000000 + off, blank)
            self._return_from_bl(uc)

        def on_write(uc, address, size, user_data):
            r0 = uc.reg_read(UC_ARM_REG_R0)
            r2 = uc.reg_read(UC_ARM_REG_R2)
            r3 = uc.reg_read(UC_ARM_REG_R3)
            off = r0 & 0x00FFFFFF
            data = bytes(uc.mem_read(r3, r2))
            self.flash_writes.append((0x08000000 + off, data))
            if off + r2 <= len(self.spiflash_backing):
                self.spiflash_backing[off : off + r2] = data
                uc.mem_write(0x08000000 + off, data)
            self._return_from_bl(uc)

        self._flash_stub_hooks.append(
            self.uc.hook_add(UC_HOOK_CODE, on_erase, begin=0x075F8, end=0x075F8)
        )
        self._flash_stub_hooks.append(
            self.uc.hook_add(UC_HOOK_CODE, on_write, begin=0x07524, end=0x07524)
        )

    def stage_stale_cache_overwrite(self, addr_offset, new_bytes, stale_bytes):
        """Simulate writing new_bytes to SPI flash while SPIM 32 KB cache still holds stale_bytes."""
        self.spiflash_backing[addr_offset : addr_offset + len(new_bytes)] = new_bytes
        self.uc.mem_write(0x08000000 + addr_offset, stale_bytes)
        span = max(len(new_bytes), len(stale_bytes))
        self.stale_ranges.append((addr_offset, span))

    def reset_frame_counters(self):
        self.spi2_tx_bytes = 0
        self.busy_polls = 0
        self.spi2_txfull_waits = 0
        self.spi2_busy_waits = 0
        self.spi2_rxfbclr_count = 0
        self.spi2_rxovif_clears = 0
        self.tmr1_ticks = 0
        self.ramwr_pixels = 0
        self.set_window_calls = 0
        self.insn_count = 0
        self.spi2_next_drain_insn = 0
        self.pdma_xfers = 0
        self.pdma_bytes = 0
        self.spi2_clock_switches = 0
        self.spi2_oc64_bytes = 0
        self.spi2_16bit_words = 0
        self.spi2_min_clkdiv_seen = self.spi2_clkdiv & 0x1FF
        self.spi2_max_hz_seen = self._spi2_current_hz()

    def _install_hooks(self):
        self.uc.hook_add(UC_HOOK_MEM_READ, self._on_mmio_read, begin=0x40000000, end=0x400FFFFF)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_mmio_write, begin=0x40000000, end=0x400FFFFF)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_scs_write, begin=0xE0000000, end=0xE000FFFF)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)

        # Deterministic software timing & debug stubs
        self.uc.hook_add(UC_HOOK_CODE, self._on_delay_ms, begin=0x055AC, end=0x055AC)
        self.uc.hook_add(UC_HOOK_CODE, self._on_delay_nop, begin=0x06FD4, end=0x06FD4)
        self.uc.hook_add(UC_HOOK_CODE, self._on_printf, begin=0x0E214, end=0x0E214)

        # Count instructions globally
        self.uc.hook_add(UC_HOOK_CODE, self._on_insn)

    def _on_insn(self, uc, address, size, user_data):
        if self.pending_spim_flush:
            self.pending_spim_flush = False
            for off, length in self.stale_ranges:
                uc.mem_write(
                    0x08000000 + off,
                    bytes(self.spiflash_backing[off : off + length]),
                )
            self.stale_ranges.clear()
        self.insn_count += 1
        if self.pdma_active_ch0 and (self.insn_count & 0x1F) == 0:
            self._service_pdma()
        if self.tmr1_period_insns is not None:
            self._tmr1_insn_accum += 1
            if self._tmr1_insn_accum >= self.tmr1_period_insns:
                self._tmr1_insn_accum -= self.tmr1_period_insns
                primask = uc.reg_read(_UC_PRIMASK_REG) if _UC_PRIMASK_REG is not None else 0
                if (primask & 1) == 0:
                    uc.mem_write(0x20000081, b"\x01")
                    b8 = (struct.unpack("<I", uc.mem_read(0x200000B8, 4))[0] + 1) & 0xFFFFFFFF
                    delay_cs = struct.unpack("<I", uc.mem_read(0x200006BC + 0x10, 4))[0]
                    if b8 >= delay_cs * 10:
                        uc.mem_write(0x200000B8, b"\x00\x00\x00\x00")
                        uc.mem_write(0x200000BC, b"\x01\x00\x00\x00")
                    else:
                        uc.mem_write(0x200000B8, struct.pack("<I", b8))
                    tick_ms = (struct.unpack("<I", uc.mem_read(0x20000420, 4))[0] + 1) & 0xFFFFFFFF
                    uc.mem_write(0x20000420, struct.pack("<I", tick_ms))
                    self.tmr1_ticks += 1
        if self.wdt_enabled and self.wdt_rsten and self.wdt_timeout_insns is not None:
            self.wdt_ticks_since_kick += 1
            if self.wdt_ticks_since_kick >= self.wdt_timeout_insns:
                self.wdt_timed_out = True
                uc.emu_stop()

    def _return_from_bl(self, uc):
        lr = uc.reg_read(UC_ARM_REG_LR)
        uc.reg_write(UC_ARM_REG_PC, lr | 1)

    def _on_delay_ms(self, uc, address, size, user_data):
        ms = uc.reg_read(UC_ARM_REG_R0)
        cur = struct.unpack("<I", uc.mem_read(0x20000420, 4))[0]
        uc.mem_write(0x20000420, struct.pack("<I", (cur + ms) & 0xFFFFFFFF))
        self._return_from_bl(uc)

    def _on_delay_nop(self, uc, address, size, user_data):
        self._return_from_bl(uc)

    def _on_printf(self, uc, address, size, user_data):
        if self.capture_uart:
            r0 = uc.reg_read(UC_ARM_REG_R0)
            try:
                raw = bytes(uc.mem_read(r0, 96)).split(b"\x00", 1)[0]
                self.printf_logs.append(raw.decode("ascii", "replace"))
            except Exception:
                pass
        self._return_from_bl(uc)

    def _on_scs_write(self, uc, access, address, size, value, user_data):
        if address == 0xE000ED88:  # SCB->CPACR
            uc.reg_write(UC_ARM_REG_C1_C0_2, value)
        elif address == 0xE000ED0C:  # AIRCR
            if (value >> 16) == 0x05FA and (value & 4):
                self.sysresetreq_count += 1
                self.cpu_reset_count += 1
                uc.emu_stop()

    def _on_mmio_read(self, uc, access, address, size, value, user_data):
        # Provide live status register values by patching backing memory before read completes
        val = None
        if address == 0x40000004:  # SYS->RSTSTS
            val = self.rststs
        elif address == 0x40000100:  # SYS->REGLCTL
            val = 1 if self.reg_unlocked else 0
        elif address == 0x40000204:  # CLK->AHBCLK
            val = self.ahbclk
        elif address == 0x40000208:  # CLK->APBCLK0
            val = self.apbclk0
        elif address == 0x40000214:  # CLK->CLKSEL1
            val = self.clksel1
        elif address == 0x40000218:  # CLK->CLKSEL2
            val = self.clksel2
        elif address == 0x40000250:  # CLK->STATUS
            val = 0x0000001F
        elif address == 0x40007004:  # SPIM->CTL1
            val = 0x00000000
        elif address == 0x40007010:  # SPIM->RX0 (JEDEC ID 0xEF4016 / SR1 WIP=0)
            val = 0x001640EF if (self.spim_ctl0 & 0x00FF0000) == 0x009F0000 else 0x00000000
        elif address == 0x4000C000:  # FMC->ISPCTL
            val = self.fmc_ispctl
        elif address == 0x4000C008:  # FMC->ISPDAT
            val = self.fmc_ispdat
        elif address == 0x4000C010:  # FMC->ISPTRG (ISPGO auto-clears)
            val = 0x00000000
        elif address == 0x4000C014:  # FMC->DFBA
            val = 0x00080000
        elif address == 0x4000C040:  # FMC->MPSTS / ISPSTS
            val = 0x00000000
        elif address == 0x40040000:  # WDT->CTL (bit 30 SYNC=0)
            val = self.wdt_ctl
        elif address == 0x40040004:  # WDT->ALTCTL
            val = self.wdt_altctl
        elif address == 0x40041000:  # RTC->INIT
            val = 0x00000001
        elif address == 0x40041004:  # RTC->RWEN
            val = 0x00010000
        elif address == 0x40050108:  # TIMER1->INTSTS
            self._update_tmr1_tif()
            val = self.tmr1_tif
        elif 0x40070000 <= address <= 0x40075FFF and (address & 0xFFF) == 0x18:  # UART FIFOSTS
            val = 0x00404000
        elif address == 0x40063000:  # SPI2->CTL
            val = self.spi2_ctl
        elif address == 0x40063004:  # SPI2->CLKDIV
            val = self.spi2_clkdiv
        elif address == 0x4006300C:  # SPI2->PDMACTL
            val = self.spi2_pdmactl
        elif address == 0x40063010:  # SPI2->FIFOCTL
            val = self.spi2_fifoctl & ~0x300
        elif address == 0x40063014:  # SPI2->STATUS
            self.busy_polls += 1
            if self.pdma_active_ch0:
                self._service_pdma()
            spiensts = 1 if (self.spi2_ctl & 1) else 0
            if self.freeze_spi2_busy:
                val = 0x00020101 | (spiensts << 15)
            elif self.simulate_spi2_fifo:
                self._drain_spi2_fifo()
                tx_lvl = self.spi2_tx_fifo_level
                rx_lvl = self.spi2_rx_fifo_level
                if tx_lvl >= 8:
                    self.spi2_txfull_waits += 1
                elif tx_lvl > 0:
                    self.spi2_busy_waits += 1
                busy = 1 if tx_lvl > 0 else 0
                txempty = 1 if tx_lvl == 0 else 0
                txfull = 1 if tx_lvl >= 8 else 0
                rxempty = 1 if rx_lvl == 0 else 0
                rxfull = 1 if rx_lvl >= 8 else 0
                rxovif = 1 if self.spi2_rxovif else 0
                val = (
                    busy
                    | (rxempty << 8)
                    | (rxfull << 9)
                    | (rxovif << 11)
                    | (spiensts << 15)
                    | (txempty << 16)
                    | (txfull << 17)
                    | ((rx_lvl & 0xF) << 24)
                    | ((tx_lvl & 0xF) << 28)
                )
            else:
                val = 0x00010100 | (spiensts << 15)
        elif address in (0x40063024, 0x40063030):  # SPI2->RX (real offset +0x30)
            val = 0x00000000
        elif 0x40008000 <= address <= 0x400080FC:  # PDMA->DSCT[0..15]
            ch = (address - 0x40008000) >> 4
            fld = address & 0xF
            val = self.pdma_dsct[ch][{0: "ctl", 4: "sa", 8: "da", 12: "next"}[fld]]
        elif address == 0x40008400:  # PDMA->CHCTL
            val = self.pdma_chctl
        elif address == 0x40008420:  # PDMA->ABTSTS
            val = self.pdma_abtsts
        elif address == 0x40008424:  # PDMA->TDSTS
            if self.pdma_active_ch0:
                self._service_pdma()
            val = self.pdma_tdsts
        elif 0x40008480 <= address <= 0x4000848C:  # PDMA->REQSEL0_3..12_15
            val = self.pdma_reqsel[(address - 0x40008480) >> 2]

        if val is not None:
            uc.mem_write(address, struct.pack("<I", val))

    def _on_mmio_write(self, uc, access, address, size, value, user_data):
        if address == 0x40000004:  # SYS->RSTSTS (W1C)
            self.rststs &= ~value
        elif address == 0x40000008:  # SYS->IPRST0
            if value & 2:
                if self.fmc_ispctl & 2:
                    self.ldrom_boot_requested = True
                    self.wdt_enabled_at_ldrom_entry = self.wdt_enabled
                self.cpu_reset_count += 1
                uc.emu_stop()
        elif address == 0x40000100:  # SYS->REGLCTL
            seq = (0x59, 0x16, 0x88)
            if value == seq[self.reg_unlock_step]:
                self.reg_unlock_step += 1
                if self.reg_unlock_step == 3:
                    self.reg_unlocked = True
                    self.reg_unlock_step = 0
            elif value == 0:
                self.reg_unlocked = False
                self.reg_unlock_step = 0
            else:
                self.reg_unlock_step = 1 if value == 0x59 else 0
        elif address == 0x40000204:  # CLK->AHBCLK
            self.ahbclk = value
        elif address == 0x40000208:  # CLK->APBCLK0
            self.apbclk0 = value
        elif address == 0x40000214:  # CLK->CLKSEL1
            self.clksel1 = value
        elif address == 0x40000218:  # CLK->CLKSEL2
            pc = uc.reg_read(UC_ARM_REG_PC)
            if pc >= 0x0002D000:
                assert self.reg_unlocked, f"Cave wrote CLK->CLKSEL2 while SYS_REGLCTL locked (PC=0x{pc:08X})"
                assert (self.spi2_ctl & 1) == 0, f"Cave wrote CLK->CLKSEL2 while SPI2 SPIEN==1 (PC=0x{pc:08X})"
                assert self.cs_pin == 1, f"Cave wrote CLK->CLKSEL2 while CS==0 (PC=0x{pc:08X})"
                if self.simulate_spi2_fifo:
                    self._drain_spi2_fifo()
                assert self.spi2_tx_fifo_level == 0, "Cave wrote CLK->CLKSEL2 while SPI2 TX FIFO non-empty!"
            if (value & 0x0C00) != (self.clksel2 & 0x0C00):
                self.spi2_clock_switches += 1
            self.clksel2 = value
        elif address == 0x40004838:  # PB14 DC pin
            self.dc_pin = value & 1
        elif address == 0x40004830:  # PB12 CS pin
            cs_val = value & 1
            if self.simulate_spi2_fifo and cs_val == 1 and not self.freeze_spi2_busy:
                self._drain_spi2_fifo()
                assert self.spi2_tx_fifo_level == 0, (
                    f"CS raised prematurely with {self.spi2_tx_fifo_level} bytes in SPI2 TX FIFO!"
                )
            self.cs_pin = cs_val
        elif address == 0x40007000:  # SPIM->CTL0
            self.spim_ctl0 = value
        elif address == 0x40007004:  # SPIM->CTL1
            if value & 0x08:
                self.cdinval_count += 1
                if self.stale_ranges:
                    self.pending_spim_flush = True
            uc.mem_write(address, struct.pack("<I", value & ~0x09))
        elif address == 0x4000C000:  # FMC->ISPCTL
            self.fmc_ispctl = value
        elif address == 0x4000C004:  # FMC->ISPADDR
            self.fmc_ispaddr = value
        elif address == 0x4000C008:  # FMC->ISPDAT
            self.fmc_ispdat = value
        elif address == 0x4000C00C:  # FMC->ISPCMD
            self.fmc_ispcmd = value
        elif address == 0x4000C010:  # FMC->ISPTRG
            if value & 1:
                if self.fmc_ispcmd == 0x0B:  # Read Company ID -> Nuvoton 0xDA
                    self.fmc_ispdat = 0x000000DA
                elif self.fmc_ispcmd == 0x0C:  # Read Device ID (M481SIDAE/M487)
                    self.fmc_ispdat = 0x00D48110
                elif self.fmc_ispcmd == 0x0D:  # Read Checksum
                    self.fmc_ispdat = sum(self.fw_bytes) & 0xFFFF
            uc.mem_write(address, b"\x00\x00\x00\x00")
        elif address == 0x40040000:  # WDT->CTL (write-protected, requires LIRC + WDTCKEN)
            if self.reg_unlocked and (self.apbclk0 & 1) and ((self.clksel1 & 3) == 3):
                self.wdt_enabled = bool(value & 0x80)
                self.wdt_rsten = bool(value & 0x02)
                self.wdt_toutsel = (value >> 8) & 0x07
                self.wdt_ctl = value & ~0x01  # SYNC=0 (authentic M480 does not reset counter via CTL)
        elif address == 0x40040004:  # WDT->ALTCTL
            if self.reg_unlocked and (self.apbclk0 & 1):
                self.wdt_altctl = value
        elif address == 0x40040008:  # WDT->RSTCNT (magic key 0x00005AA5)
            if value == 0x00005AA5 and (self.apbclk0 & 1):
                self.wdt_reset_count += 1
                self.wdt_ticks_since_kick = 0
        elif address == 0x40050108:  # TIMER1->INTSTS (W1C across APB0 -> 12 MHz HIRC sync)
            if value & 1:
                self._update_tmr1_tif()
                if self.tmr1_tif:
                    if self.simulate_tmr1_sync_delay:
                        if self.tmr1_clear_at_insn is None:
                            self.tmr1_clear_at_insn = self.insn_count + self.tmr1_sync_insns
                    else:
                        self.tmr1_tif = 0
                        self.tmr1_clear_at_insn = None
        elif address == 0x40063000:  # SPI2->CTL
            pc = uc.reg_read(UC_ARM_REG_PC)
            if pc >= 0x0002D000 and ((value ^ self.spi2_ctl) & (0x1F << 8)) != 0:
                assert (self.spi2_ctl & 1) == 0, f"Cave changed SPI2 DWIDTH while SPIEN==1 (PC=0x{pc:08X})"
                assert self.cs_pin == 1, f"Cave changed SPI2 DWIDTH while CS==0 (PC=0x{pc:08X})"
            self.spi2_ctl = value
        elif address == 0x40063004:  # SPI2->CLKDIV
            pc = uc.reg_read(UC_ARM_REG_PC)
            if pc >= 0x0002D000:
                assert (self.spi2_ctl & 1) == 0, f"Cave wrote SPI2->CLKDIV while SPIEN==1 (PC=0x{pc:08X})"
                assert self.cs_pin == 1, f"Cave wrote SPI2->CLKDIV while CS==0 (PC=0x{pc:08X})"
                if self.simulate_spi2_fifo:
                    self._drain_spi2_fifo()
                assert self.spi2_tx_fifo_level == 0, "Cave wrote SPI2->CLKDIV while SPI2 TX FIFO non-empty!"
                if (value & 0x1FF) != (self.spi2_clkdiv & 0x1FF):
                    self.spi2_clock_switches += 1
            self.spi2_clkdiv = value & 0x1FF
        elif address == 0x4006300C:  # SPI2->PDMACTL
            if value & 4:  # PDMARST
                self.pdma_active_ch0 = False
            self.spi2_pdmactl = value & ~4
            if (self.spi2_pdmactl & 1) != 0:
                self._maybe_start_pdma_ch0()
        elif 0x40008000 <= address <= 0x400080FC:  # PDMA->DSCT[0..15]
            ch = (address - 0x40008000) >> 4
            fld = address & 0xF
            key = {0: "ctl", 4: "sa", 8: "da", 12: "next"}[fld]
            self.pdma_dsct[ch][key] = value
            if ch == 0 and fld == 0:
                self._maybe_start_pdma_ch0()
        elif address == 0x40008400:  # PDMA->CHCTL
            self.pdma_chctl = value & 0xFFFF
            if (self.pdma_chctl & 1) == 0:
                self.pdma_active_ch0 = False
        elif address == 0x40008420:  # PDMA->ABTSTS (W1C)
            self.pdma_abtsts &= ~value
        elif address == 0x40008424:  # PDMA->TDSTS (W1C)
            self.pdma_tdsts &= ~value
        elif address == 0x40008460:  # PDMA->CHRST
            if value & 1:
                self.pdma_active_ch0 = False
                self.pdma_chctl &= ~1
                self.pdma_dsct[0]["ctl"] &= ~3
        elif 0x40008480 <= address <= 0x4000848C:  # PDMA->REQSEL0_3..12_15
            self.pdma_reqsel[(address - 0x40008480) >> 2] = value
        elif address == 0x40063010:  # SPI2->FIFOCTL
            if value & (1 << 8):  # RXFBCLR
                self.spi2_rx_fifo_level = 0
                self.spi2_rxfbclr_count += 1
            if value & (1 << 9):  # TXFBCLR
                self.spi2_tx_fifo_level = 0
            self.spi2_fifoctl = value & ~0x300
        elif address == 0x40063014:  # SPI2->STATUS
            if value & (1 << 11):  # RXOVIF (W1C)
                self.spi2_rxovif = False
                self.spi2_rxovif_clears += 1
        elif address == 0x40063020:  # SPI2->TX
            hz = self._spi2_current_hz()
            if self.simulate_spi2_fifo:
                self._drain_spi2_fifo()
                assert self.spi2_tx_fifo_level < 8, "SPI2 TX FIFO overflow: wrote TX while TXFULL==1!"
                if self.spi2_tx_fifo_level == 0:
                    self.spi2_next_drain_insn = self.insn_count + self._spi2_insns_per_word()
                self.spi2_tx_fifo_level += 1
                if self.spi2_rx_fifo_level >= 8:
                    self.spi2_rxovif = True
                else:
                    self.spi2_rx_fifo_level += 1
            if self.cs_pin == 0:
                dwidth = (self.spi2_ctl >> 8) & 0x1F
                if dwidth == 16 and self.dc_pin == 1:
                    self._handle_spi2_byte((value >> 8) & 0xFF)
                    self._handle_spi2_byte(value & 0xFF)
                    self.spi2_16bit_words += 1
                    if hz > 50_000_000:
                        self.spi2_oc64_bytes += 2
                else:
                    self._handle_spi2_byte(value & 0xFF)
                    if hz > 50_000_000:
                        self.spi2_oc64_bytes += 1

    def _handle_spi2_byte(self, b):
        self.spi2_tx_bytes += 1
        if self.dc_pin == 0:
            self.lcd_cmd = b
            self.cmd_args.clear()
            if b not in self.lcd_cmds_seen:
                self.lcd_cmds_seen.append(b)
            if b == 0x2C:
                self.set_window_calls += 1
                self.ramwr_byte_buf.clear()
                self.win_x = self.win_x0
                self.win_y = self.win_y0
            return

        # DC == 1 (Data)
        if self.lcd_cmd == 0x2C:
            self.ramwr_byte_buf.append(b)
            if len(self.ramwr_byte_buf) == 2:
                px565 = (self.ramwr_byte_buf[0] << 8) | self.ramwr_byte_buf[1]
                self.ramwr_byte_buf.clear()
                fb_w, fb_h = (320, 240) if (self.madctl & 0x20) else (240, 320)
                if 0 <= self.win_x < fb_w and 0 <= self.win_y < fb_h:
                    self.fb[self.win_y * fb_w + self.win_x] = px565
                self.ramwr_pixels += 1
                self.win_x += 1
                if self.win_x > self.win_x1:
                    self.win_x = self.win_x0
                    self.win_y += 1
        else:
            self.cmd_args.append(b)
            if self.lcd_cmd == 0x2A and len(self.cmd_args) == 4:
                self.win_x0 = (self.cmd_args[0] << 8) | self.cmd_args[1]
                self.win_x1 = (self.cmd_args[2] << 8) | self.cmd_args[3]
            elif self.lcd_cmd == 0x2B and len(self.cmd_args) == 4:
                self.win_y0 = (self.cmd_args[0] << 8) | self.cmd_args[1]
                self.win_y1 = (self.cmd_args[2] << 8) | self.cmd_args[3]
            elif self.lcd_cmd == 0x36 and len(self.cmd_args) == 1:
                self.madctl = self.cmd_args[0]
            elif self.lcd_cmd == 0x3A and len(self.cmd_args) == 1:
                self.colmod = self.cmd_args[0]

    def _on_unmapped(self, uc, access, address, size, value, user_data):
        pc = uc.reg_read(UC_ARM_REG_PC)
        lr = uc.reg_read(UC_ARM_REG_LR)
        sp = uc.reg_read(UC_ARM_REG_SP)
        raise RuntimeError(
            f"Unmapped memory access={access} addr=0x{address:08X} size={size} val=0x{value:X} "
            f"at PC=0x{pc:08X} LR=0x{lr:08X} SP=0x{sp:08X}"
        )

    def _on_intr(self, uc, intno, user_data):
        pc = uc.reg_read(UC_ARM_REG_PC)
        lr = uc.reg_read(UC_ARM_REG_LR)
        sp = uc.reg_read(UC_ARM_REG_SP)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        self.fault_events.append((intno, pc, lr, sp, r0))
        raise RuntimeError(
            f"CPU Exception intno={intno} at PC=0x{pc:08X} LR=0x{lr:08X} SP=0x{sp:08X} R0=0x{r0:08X}"
        )

    def _dump_state(self, err):
        pc = self.uc.reg_read(UC_ARM_REG_PC)
        lr = self.uc.reg_read(UC_ARM_REG_LR)
        sp = self.uc.reg_read(UC_ARM_REG_SP)
        r0 = self.uc.reg_read(UC_ARM_REG_R0)
        r1 = self.uc.reg_read(UC_ARM_REG_R1)
        r2 = self.uc.reg_read(UC_ARM_REG_R2)
        r3 = self.uc.reg_read(UC_ARM_REG_R3)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        dis = []
        try:
            raw = bytes(self.uc.mem_read(pc, 16))
            dis = [f"0x{i.address:05X}: {i.mnemonic} {i.op_str}" for i in md.disasm(raw, pc)]
        except Exception:
            raw = b""
        raise RuntimeError(
            f"Unicorn halted ({err}) at PC=0x{pc:08X} LR=0x{lr:08X} SP=0x{sp:08X} "
            f"R0=0x{r0:08X} R1=0x{r1:08X} R2=0x{r2:08X} R3=0x{r3:08X} "
            f"insns={self.insn_count} raw={raw.hex()} dis={dis[:4]}"
        ) from err

    def boot_to_main_loop(self, max_insns=None):
        """Boot from Reset_Handler (0x231) cleanly through SystemInit, __main, SYS_Init, GUI_Init, and 0x6D90."""
        if max_insns is None:
            max_insns = 30_000_000 if self.simulate_spi2_fifo else 15_000_000
        sp_init, reset_vec = struct.unpack_from("<II", self.fw_bytes, 0)
        self.uc.reg_write(UC_ARM_REG_SP, sp_init)
        # Skip blocking on splash Show_GIF inside main(); stop right at 0x06E32!
        try:
            self.uc.emu_start(reset_vec, 0x06E32, timeout=0, count=max_insns)
        except Exception as e:
            self._dump_state(e)
        pc = self.uc.reg_read(UC_ARM_REG_PC)
        assert pc == 0x06E32, f"Boot did not reach 0x06E32 cleanly (stopped at PC=0x{pc:08X}, insns={self.insn_count})"
        return {
            "boot_insns": self.insn_count,
            "madctl": self.madctl,
            "colmod": self.colmod,
            "lcd_cmds_seen": [f"0x{c:02X}" for c in self.lcd_cmds_seen],
            "printf_logs": self.printf_logs,
        }

    def call_thumb(self, fn_addr, r0=0, r1=0, r2=0, r3=0, max_insns=None):
        if max_insns is None:
            max_insns = 30_000_000 if self.simulate_spi2_fifo else 20_000_000
        sentinel = 0x20027F00  # High SRAM sentinel stop address
        self.uc.mem_write(sentinel, b"\x00\xBF\x00\xBF")  # nop; nop
        sp0 = self.uc.reg_read(UC_ARM_REG_SP)
        self.uc.reg_write(UC_ARM_REG_R0, r0)
        self.uc.reg_write(UC_ARM_REG_R1, r1)
        self.uc.reg_write(UC_ARM_REG_R2, r2)
        self.uc.reg_write(UC_ARM_REG_R3, r3)
        self.uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
        self.uc.emu_start(fn_addr | 1, sentinel, timeout=0, count=max_insns)
        pc = self.uc.reg_read(UC_ARM_REG_PC)
        sp1 = self.uc.reg_read(UC_ARM_REG_SP)
        assert pc == sentinel, f"call_thumb(0x{fn_addr:05X}) stopped early at PC=0x{pc:08X}"
        assert sp1 == sp0, f"Stack imbalance in call_thumb(0x{fn_addr:05X}): sp0=0x{sp0:08X} vs sp1=0x{sp1:08X}"
        return self.uc.reg_read(UC_ARM_REG_R0)

    def trigger_tmr1_irq(self, max_tail_chains=8, unstack_insns=12):
        """Trigger a single 1 ms TIMER1 interrupt via Vector #49 (0xC4) with Cortex-M4 tail-chaining."""
        self.tmr1_tif = 1
        self.tmr1_clear_at_insn = None
        vec = struct.unpack_from("<I", self.fw_bytes, 0xC4)[0]
        executions = 0
        for _ in range(max_tail_chains):
            self.call_thumb(vec & ~1, max_insns=50_000)
            executions += 1
            self.tmr1_isr_entries += 1
            self.insn_count += unstack_insns
            self._update_tmr1_tif()
            if self.tmr1_tif == 0:
                break
            self.tmr1_tail_chains += 1
        return executions

    def inject_hardfault(
        self,
        fault_pc=0x0002D123,
        fault_lr=0x00006E51,
        cfsr=0x00008200,
        bfar=0xBAD00000,
        max_insns=50_000,
    ):
        sp = self.uc.reg_read(UC_ARM_REG_SP)
        frame_sp = (sp - 32) & ~7
        frame = struct.pack("<8I", 0, 0, 0, 0, 0, fault_lr, fault_pc, 0x01000000)
        self.uc.mem_write(frame_sp, frame)
        self.uc.reg_write(UC_ARM_REG_SP, frame_sp)
        if hasattr(_uc_arm_const, "UC_ARM_REG_MSP"):
            self.uc.reg_write(_uc_arm_const.UC_ARM_REG_MSP, frame_sp)
        self.uc.mem_write(0xE000ED28, struct.pack("<I", cfsr))
        self.uc.mem_write(0xE000ED2C, struct.pack("<I", 0x40000000))  # FORCED
        self.uc.mem_write(0xE000ED34, struct.pack("<I", 0))
        self.uc.mem_write(0xE000ED38, struct.pack("<I", bfar))
        xpsr = self.uc.reg_read(UC_ARM_REG_XPSR)
        self.uc.reg_write(UC_ARM_REG_XPSR, (xpsr & ~0x1FF) | 0x01000003)  # Handler mode HardFault
        self.uc.reg_write(UC_ARM_REG_LR, 0xFFFFFFF9)
        hf_vec = struct.unpack_from("<I", self.fw_bytes, 0x0C)[0]
        self.sysresetreq_count = 0
        self.uc.emu_start(hf_vec, 0, timeout=0, count=max_insns)
        return self.sysresetreq_count > 0

    def clone_warm_reset(self, rststs=0x20):
        """Simulate warm reset (SYSRESETREQ/WDTRF): SRAM retained, CPU & peripherals reset."""
        sram = bytes(self.uc.mem_read(0x20000000, 0x28000))
        new_emu = K360Emulator(
            self.fw_bytes,
            spiflash_bytes=bytes(self.spiflash_backing),
            custom_gif_bytes=None,
            rststs_init=rststs,
            capture_uart=self.capture_uart,
            wdt_timeout_insns=self.wdt_timeout_insns,
            simulate_spi2_fifo=self.simulate_spi2_fifo,
            spi2_insns_per_byte=self.spi2_insns_per_byte,
            tmr1_period_insns=self.tmr1_period_insns,
            dynamic_spi2_clock=self.dynamic_spi2_clock,
            include_suspitv=self.include_suspitv,
            simulate_tmr1_sync_delay=self.simulate_tmr1_sync_delay,
            tmr1_sync_insns=self.tmr1_sync_insns,
        )
        new_emu.uc.mem_write(0x20000000, sram)
        return new_emu

    def read_p3_telemetry(self):
        raw = bytes(self.uc.mem_read(0x2001FF48, 16))
        perf_active, patch2_frames, patch3a_calls, patch3a_bytes = struct.unpack("<4I", raw)
        return {
            "perf_active": perf_active,
            "patch2_frames": patch2_frames,
            "patch3a_calls": patch3a_calls,
            "patch3a_bytes": patch3a_bytes,
        }

    def read_p4_telemetry(self, index_addr=0x2001E000):
        raw_cnt = bytes(self.uc.mem_read(0x2001FF58, 12))
        index_builds, fast_frames, fallback_frames = struct.unpack("<3I", raw_cnt)
        raw_hdr = bytes(self.uc.mem_read(index_addr, 32))
        magic, gif_ptr, gif_size, header_len, num_frames, w, h, spim_gen, fp = struct.unpack(
            "<5I2H2I", raw_hdr
        )
        return {
            "index_builds": index_builds,
            "fast_frames": fast_frames,
            "fallback_frames": fallback_frames,
            "cache_magic": magic,
            "gif_ptr": gif_ptr,
            "gif_size": gif_size,
            "header_len": header_len,
            "num_frames": num_frames,
            "width": w,
            "height": h,
            "spim_inval_gen": spim_gen,
            "fingerprint": fp,
        }

    def read_p5_telemetry(self):
        raw = bytes(self.uc.mem_read(0x2001FF64, 16))
        p5_fast, p5_fallback, p5_spans, p5_erase_blocks = struct.unpack("<4I", raw)
        return {
            "p5_fast_frames": p5_fast,
            "p5_fallback_frames": p5_fallback,
            "p5_spans_flushed": p5_spans,
            "p5_erase_blocks": p5_erase_blocks,
        }

    def read_p6_telemetry(self):
        raw = bytes(self.uc.mem_read(0x2001FF74, 16))
        pdma_xfers, pdma_bytes, fullframe_frames, lzw_fast_frames = struct.unpack("<4I", raw)
        return {
            "p6_pdma_xfers": pdma_xfers,
            "p6_pdma_bytes": pdma_bytes,
            "p6_fullframe_frames": fullframe_frames,
            "p6_lzw_fast_frames": lzw_fast_frames,
        }

    def read_p7_telemetry(self):
        raw = bytes(self.uc.mem_read(0x2001FF84, 16))
        oc64_frames, oc64_switches, last_clkdiv, fast_vstream_frames = struct.unpack("<4I", raw)
        return {
            "p7_oc64_frames": oc64_frames,
            "p7_oc64_switches": oc64_switches,
            "p7_spi2_last_clkdiv": last_clkdiv,
            "p7_fast_vstream_frames": fast_vstream_frames,
        }

    def read_p8_telemetry(self):
        raw = bytes(self.uc.mem_read(0x2001FF94, 16))
        tmr1_irqs, tmr1_spurious, k360s_frames, k360s_rects = struct.unpack("<4I", raw)
        return {
            "p8_tmr1_irqs": tmr1_irqs,
            "p8_tmr1_spurious": tmr1_spurious,
            "p8_k360s_frames": k360s_frames,
            "p8_k360s_rects": k360s_rects,
        }

    def read_k360s_state(self):
        raw = bytes(self.uc.mem_read(0x2001ECA0, 36))
        (
            magic,
            ptr,
            size,
            spim_inval_gen,
            fingerprint,
            frame_idx,
            next_due_ms,
            frames_drawn,
            rects_drawn,
        ) = struct.unpack("<9I", raw)
        return {
            "magic": magic,
            "ptr": ptr,
            "size": size,
            "spim_inval_gen": spim_inval_gen,
            "fingerprint": fingerprint,
            "frame_idx": frame_idx,
            "next_due_ms": next_due_ms,
            "frames_drawn": frames_drawn,
            "rects_drawn": rects_drawn,
        }

    def read_safety_mailbox(self):
        raw = bytes(self.uc.mem_read(0x2001FF00, 64))
        words = struct.unpack("<16I", raw)
        fields = [
            "magic",
            "inv_magic",
            "safe_mode",
            "boot_fail_count",
            "last_fault_kind",
            "last_rststs",
            "fault_pc",
            "fault_lr",
            "fault_cfsr",
            "fault_hfsr",
            "fault_bfar",
            "fault_mmfar",
            "wdt_kicks",
            "spim_inval_count",
            "boot_healthy",
            "checksum",
        ]
        d = dict(zip(fields, words))
        xor_val = 0xA55A5AA5
        for w in words[:15]:
            xor_val ^= w
        d["checksum_ok"] = (
            d["magic"] == 0x4B333630
            and d["inv_magic"] == 0xB4CCC9CF
            and d["checksum"] == xor_val
        )
        return d

    def get_fb_rgb888(self):
        bgr = bool(self.madctl & 0x08)
        return [rgb565_to_rgb888(px, bgr=bgr) for px in self.fb]

    def get_fb_image(self):
        fb_w, fb_h = (320, 240) if (self.madctl & 0x20) else (240, 320)
        img = Image.new("RGB", (fb_w, fb_h))
        img.putdata(self.get_fb_rgb888())
        return img


def run_baseline_and_save():
    fw = open(STOCK_LCD_PATH, "rb").read()
    flash = open(STOCK_FLASH_PATH, "rb").read()
    gif_bytes = open(DEFAULT_GIF_PATH, "rb").read()

    emu = K360Emulator(fw, spiflash_bytes=flash, custom_gif_bytes=gif_bytes, capture_uart=True)
    t0 = time.time()
    boot_info = emu.boot_to_main_loop()
    t_boot = time.time() - t0
    print(
        f"Booted to 0x06E32 in {t_boot:.2f}s ({boot_info['boot_insns']:,} insns): "
        f"MADCTL=0x{boot_info['madctl']:02X}, COLMOD=0x{boot_info['colmod']:02X}, "
        f"cmds={boot_info['lcd_cmds_seen']}"
    )
    if boot_info["printf_logs"]:
        print("Boot UART logs:", boot_info["printf_logs"])

    # Clear Show_GIF state & FB cleanly for custom GIF run
    ref_frames = decode_gif_reference_rgb888(DEFAULT_GIF_PATH, 240, 320)
    bgr = bool(emu.madctl & 0x08)
    print(f"Decoded {len(ref_frames)} reference frames (MADCTL BGR bit = {bgr})")

    # Force prev_gif_ptr != 0x08E00004 so first Show_GIF initializes cleanly
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    frame_records = []
    tile_imgs = []

    t_anim0 = time.time()
    # Call 1 loads GUI_GIF_GetInfo (0x200002EC starts 0 -> init resets prev pointer); Frame loop runs 0..19
    for fi in range(len(ref_frames)):
        emu.reset_frame_counters()
        if fi == 0:
            # First call to Show_GIF runs GetInfo and sets internal active flag without drawing
            emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)
            num_images = struct.unpack("<I", emu.uc.mem_read(0x200006B0 + 8, 4))[0]
            assert num_images == len(ref_frames), f"Expected NumImages={len(ref_frames)}, got {num_images}"
        # Trigger frame timer & draw frame fi
        emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        emu.call_thumb(0x080E0, r0=0x08E00004, r1=len(gif_bytes), r2=1)

        ref_565 = [rgb888_to_rgb565(*px) for px in ref_frames[fi]]
        mismatches = sum(1 for a, b in zip(emu.fb, ref_565) if a != b)
        assert mismatches == 0, (
            f"Frame #{fi} pixel mismatch count={mismatches}! (MADCTL=0x{emu.madctl:02X}, bgr={bgr})"
        )

        fb_raw = struct.pack("<76800H", *emu.fb)
        fb_sha = hashlib.sha256(fb_raw).hexdigest()
        rec = {
            "frame": fi,
            "fb_sha256": fb_sha,
            "spi2_tx_bytes": emu.spi2_tx_bytes,
            "set_window_calls": emu.set_window_calls,
            "ramwr_pixels": emu.ramwr_pixels,
            "busy_polls": emu.busy_polls,
            "insn_count": emu.insn_count,
            "mismatch_pixels": mismatches,
        }
        frame_records.append(rec)
        if fi < 10:
            tile_imgs.append(emu.get_fb_image())
        print(
            f"  Frame #{fi:2d}: tx={rec['spi2_tx_bytes']:6,d}B win={rec['set_window_calls']:4,d} "
            f"px={rec['ramwr_pixels']:5,d} busy={rec['busy_polls']:6,d} "
            f"insns={rec['insn_count']:8,d} mismatch={mismatches} sha={fb_sha[:12]}"
        )

    t_anim = time.time() - t_anim0
    n = len(frame_records)
    summary = {
        "frames": n,
        "elapsed_sec": round(t_anim, 2),
        "madctl_hex": f"0x{emu.madctl:02X}",
        "colmod_hex": f"0x{emu.colmod:02X}",
        "avg_spi2_tx_bytes": sum(r["spi2_tx_bytes"] for r in frame_records) / n,
        "avg_set_window_calls": sum(r["set_window_calls"] for r in frame_records) / n,
        "avg_ramwr_pixels": sum(r["ramwr_pixels"] for r in frame_records) / n,
        "avg_busy_polls": sum(r["busy_polls"] for r in frame_records) / n,
        "avg_insn_count": sum(r["insn_count"] for r in frame_records) / n,
        "total_mismatch_pixels": sum(r["mismatch_pixels"] for r in frame_records),
    }
    print(
        f"\n20-Frame Stock Baseline PASSED in {t_anim:.2f}s: "
        f"avg_tx={summary['avg_spi2_tx_bytes']:,.1f} B/f, "
        f"avg_win={summary['avg_set_window_calls']:,.1f}/f, "
        f"avg_px={summary['avg_ramwr_pixels']:,.1f}/f, "
        f"avg_busy={summary['avg_busy_polls']:,.1f}/f, "
        f"avg_insns={summary['avg_insn_count']:,.0f}/f, "
        f"mismatches={summary['total_mismatch_pixels']}"
    )

    # Also test first 5 frames of Official Animation #1 (0x080C0004? Wait: table @0x2CC78 is 0x080C0000!)
    print("\nTesting Official Animation #1 (@0x080C0000, 131,468 B) first 5 frames...")
    emu.uc.mem_write(0x200002E8, b"\x00\x00\x00\x00")
    off1_records = []
    for fi in range(5):
        emu.reset_frame_counters()
        if fi == 0:
            emu.call_thumb(0x080E0, r0=0x080C0000, r1=131468, r2=1)
            n_off1 = struct.unpack("<I", emu.uc.mem_read(0x200006B0 + 8, 4))[0]
            assert n_off1 == 50, f"Expected Official #1 NumImages=50, got {n_off1}"
        emu.uc.mem_write(0x200000BC, struct.pack("<I", 1))
        emu.call_thumb(0x080E0, r0=0x080C0000, r1=131468, r2=1)
        off1_records.append(
            {
                "frame": fi,
                "spi2_tx_bytes": emu.spi2_tx_bytes,
                "set_window_calls": emu.set_window_calls,
                "ramwr_pixels": emu.ramwr_pixels,
                "insn_count": emu.insn_count,
            }
        )
        print(
            f"  Official #1 Frame #{fi}: tx={emu.spi2_tx_bytes:6,d}B win={emu.set_window_calls:4,d} "
            f"px={emu.ramwr_pixels:5,d} insns={emu.insn_count:8,d}"
        )

    # Save golden tile (5x2 frames 0..9) + golden JSON
    tile = Image.new("RGB", (240 * 5, 320 * 2), (255, 255, 255))
    for idx, im in enumerate(tile_imgs):
        cx = (idx % 5) * 240
        cy = (idx // 5) * 320
        tile.paste(im, (cx, cy))
    tile_path = "/root/k360-fw-patch/golden/golden_pet_v3_tile.png"
    tile.save(tile_path)

    golden_path = "/root/k360-fw-patch/golden/golden_pet_v3.json"
    with open(golden_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "stock_sha256": hashlib.sha256(fw).hexdigest(),
                "gif_sha256": hashlib.sha256(gif_bytes).hexdigest(),
                "boot_info": boot_info,
                "summary": summary,
                "frames": frame_records,
                "official_1_sample_frames": off1_records,
            },
            f,
            indent=2,
        )
    print(f"Saved {tile_path} and {golden_path}")


if __name__ == "__main__":
    run_baseline_and_save()
