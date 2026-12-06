#!/usr/bin/env python3
"""Phase 4 Builder: Safety Core + Patch 1 (CDINVAL) + Patch 2 (Pacing) + Patch 3A (SPI2 FIFO) + Patch 4 (O(1) GIF Frame Index)."""

import json
import os
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from patch_framework import (
    FROZEN_SAFETY_RANGES,
    apply_patch,
    compile_cave,
    encode_thumb_bl,
    load_stock,
    static_audit,
)

CAVE_BASE = 0x0002D000
BUILD_DIR = "/root/k360-fw-patch/build"
OUT_BIN = os.path.join(BUILD_DIR, "k360_p4_index.bin")
OUT_META = os.path.join(BUILD_DIR, "k360_p4_meta.json")

MAILBOX_ADDR = 0x2001FF00
P3_PERF_ACTIVE_ADDR = 0x2001FF48
P3_PERF_MAGIC = 0xA55A0001
P4_INDEX_ADDR = 0x2001E000
P4_CACHE_MAGIC = 0x50344958  # "P4IX"

# Exact verified stock bytes at the 7 hook sites (Show_GIF step unified at 0x08172)
HOOK_SITES = {
    "hardfault_lit": (0x0022C, bytes.fromhex("f55d0000")),
    "lcd_wdm_vtable": (0x06ACC, bytes.fromhex("19e10000")),
    "splash_show_gif": (0x06E3C, bytes.fromhex("01f050f9")),
    "mainloop_isp_poll": (0x06E4C, bytes.fromhex("01f05afe")),
    "spim_dmm_tail": (0x075EE, bytes.fromhex("236000bf")),
    "show_gif_step": (0x08172, bytes.fromhex("fbf78ffb2048")),
    "main_spim_init": (0x0EC84, bytes.fromhex("00f014f9")),
}

TRAMPOLINE_S = r"""
    .syntax unified
    .thumb
    .section .text.entry, "ax", %progbits

    .global safety_spim_dmm_trampoline
    .type safety_spim_dmm_trampoline, %function
safety_spim_dmm_trampoline:
    push    {r3, lr}
    bl      safety_spim_pre_dmm
    pop     {r3, lr}
    str     r3, [r4]
    bx      lr
"""

SAFETY_P4_C = r"""
typedef unsigned int uint32_t;
typedef unsigned short uint16_t;
typedef unsigned char uint8_t;

#define MAILBOX_ADDR      0x2001FF00u
#define MAILBOX_MAGIC     0x4B333630u
#define MAILBOX_INV_MAGIC 0xB4CCC9CFu
#define MAILBOX_XOR_SALT  0xA55A5AA5u

#define SYS_TICK_MS       ((volatile uint32_t *)0x20000420u)
#define WDT_LAST_KICK_MS  ((volatile uint32_t *)0x2001FF40u)
#define WDT_POLL_CNT      ((volatile uint32_t *)0x2001FF44u)

/* Phase 3 & Phase 4 High SRAM Telemetry + Dual Gate */
#define P3_PERF_MAGIC      0xA55A0001u
#define P3_PERF_ACTIVE     ((volatile uint32_t *)0x2001FF48u)
#define P3_PATCH2_FRAMES   ((volatile uint32_t *)0x2001FF4Cu)
#define P3_PATCH3A_CALLS   ((volatile uint32_t *)0x2001FF50u)
#define P3_PATCH3A_BYTES   ((volatile uint32_t *)0x2001FF54u)
#define P4_INDEX_BUILDS    ((volatile uint32_t *)0x2001FF58u)
#define P4_FAST_FRAMES     ((volatile uint32_t *)0x2001FF5Cu)
#define P4_FALLBACK_FRAMES ((volatile uint32_t *)0x2001FF60u)

#define P4_INDEX_ADDR      0x2001E000u
#define P4_CACHE_MAGIC     0x50344958u
#define P4_MAX_FRAMES      256u

/* Stock Show_GIF & TMR1 SRAM variables */
#define TMR1_TICK_FLAG     ((volatile uint8_t  *)0x20000081u)
#define GIF_FRAME_IDX      ((volatile uint32_t *)0x200000B4u)
#define GIF_TICK_MS        ((volatile uint32_t *)0x200000B8u)
#define GIF_TIMER_EXPIRED  ((volatile uint32_t *)0x200000BCu)

/* M481 Peripheral MMIO */
#define SYS_RSTSTS         ((volatile uint32_t *)0x40000004u)
#define SYS_REGLCTL        ((volatile uint32_t *)0x40000100u)
#define CLK_APBCLK0        ((volatile uint32_t *)0x40000208u)
#define CLK_CLKSEL1        ((volatile uint32_t *)0x40000214u)
#define GPIO_PB12_CS       ((volatile uint32_t *)0x40004830u)
#define GPIO_PB14_DC       ((volatile uint32_t *)0x40004838u)
#define SPIM_CTL1          ((volatile uint32_t *)0x40007004u)
#define WDT_CTL            ((volatile uint32_t *)0x40040000u)
#define WDT_ALTCTL         ((volatile uint32_t *)0x40040004u)
#define WDT_RSTCNT         ((volatile uint32_t *)0x40040008u)
#define WDT_RSTCNT_KEY     0x00005AA5u
#define SPI2_FIFOCTL       ((volatile uint32_t *)0x40063010u)
#define SPI2_STATUS        ((volatile uint32_t *)0x40063014u)
#define SPI2_TX            ((volatile uint32_t *)0x40063020u)
#define SCB_CFSR           ((volatile uint32_t *)0xE000ED28u)
#define SCB_HFSR           ((volatile uint32_t *)0xE000ED2Cu)
#define SCB_MMFAR          ((volatile uint32_t *)0xE000ED34u)
#define SCB_BFAR           ((volatile uint32_t *)0xE000ED38u)
#define SCB_AIRCR          ((volatile uint32_t *)0xE000ED0Cu)

typedef int (*GUI_GET_DATA_FN)(void *p, const uint8_t **ppData, uint32_t numBytes, uint32_t off);

/* Stock Firmware Entry Points (LSB=1 enforces Thumb BLX/BX) */
#define FN_GUI_GIF_DRAW_SUB       ((int (*)(uint32_t, uint32_t, int, int, int))0x000037B5u)
#define FN_GUI_GIF_DRAW_SUB_EX    ((int (*)(GUI_GET_DATA_FN, void *, int, int, int))0x000037D5u)
#define FN_GUI_GIF_GET_IMAGE_INFO ((int (*)(uint32_t, uint32_t, uint32_t *, uint32_t))0x00003895u)
#define FN_LCD_WDM_STOCK          ((void (*)(const uint8_t *, int))0x0000E119u)
#define FN_SPIM_INIT              ((void (*)(void))0x0000EEB1u)
#define FN_UART_ISP               ((void (*)(void))0x00008B05u)
#define FN_SHOW_GIF               ((uint32_t (*)(uint32_t, uint32_t, uint32_t))0x000080E1u)

/* Stock UART Packet Ring Buffer SRAM Locations */
#define UART_PKT_PENDING   ((volatile uint8_t *)0x2000032Cu)
#define UART_PKT_RD_IDX    ((volatile uint8_t *)0x20000335u)
#define UART_PKT_RING      0x20000738u

#define FAULT_NONE         0u
#define FAULT_WDT_RESET    1u
#define FAULT_HARDFAULT    2u
#define FAULT_BOOT_LIMIT   3u

typedef struct {
    uint32_t magic;
    uint32_t inv_magic;
    uint32_t safe_mode;
    uint32_t boot_fail_count;
    uint32_t last_fault_kind;
    uint32_t last_rststs;
    uint32_t fault_pc;
    uint32_t fault_lr;
    uint32_t fault_cfsr;
    uint32_t fault_hfsr;
    uint32_t fault_bfar;
    uint32_t fault_mmfar;
    uint32_t wdt_kicks;
    uint32_t spim_inval_count;
    uint32_t boot_healthy;
    uint32_t checksum;
} SafetyMailbox;

typedef struct {
    uint32_t magic;
    uint32_t gif_ptr;
    uint32_t gif_size;
    uint32_t header_len;
    uint32_t num_frames;
    uint16_t width;
    uint16_t height;
    uint32_t spim_inval_gen;
    uint32_t fingerprint;
    uint32_t frame_off[P4_MAX_FRAMES];
    uint32_t img_off[P4_MAX_FRAMES];
    uint16_t frame_delay[P4_MAX_FRAMES];
    uint8_t  frame_disp[P4_MAX_FRAMES];
    uint8_t  frame_flags[P4_MAX_FRAMES];
} P4IndexCache;

typedef struct {
    const uint8_t *gif_base;
    uint32_t gif_size;
    uint32_t header_len;
    uint32_t target_off;
} P4StreamCtx;

static uint32_t mb_xor(volatile const SafetyMailbox *mb) {
    uint32_t x = MAILBOX_XOR_SALT;
    x ^= mb->magic;
    x ^= mb->inv_magic;
    x ^= mb->safe_mode;
    x ^= mb->boot_fail_count;
    x ^= mb->last_fault_kind;
    x ^= mb->last_rststs;
    x ^= mb->fault_pc;
    x ^= mb->fault_lr;
    x ^= mb->fault_cfsr;
    x ^= mb->fault_hfsr;
    x ^= mb->fault_bfar;
    x ^= mb->fault_mmfar;
    x ^= mb->wdt_kicks;
    x ^= mb->spim_inval_count;
    x ^= mb->boot_healthy;
    return x;
}

static int mailbox_valid(volatile const SafetyMailbox *mb) {
    if (mb->magic != MAILBOX_MAGIC) {
        return 0;
    }
    if (mb->inv_magic != MAILBOX_INV_MAGIC) {
        return 0;
    }
    return mb->checksum == mb_xor(mb);
}

static void mailbox_seal(volatile SafetyMailbox *mb) {
    mb->magic = MAILBOX_MAGIC;
    mb->inv_magic = MAILBOX_INV_MAGIC;
    mb->checksum = mb_xor(mb);
}

static void sys_unlock(void) {
    for (uint32_t i = 0u; i < 16u; ++i) {
        *SYS_REGLCTL = 0x59u;
        *SYS_REGLCTL = 0x16u;
        *SYS_REGLCTL = 0x88u;
        if ((*SYS_REGLCTL & 1u) != 0u) {
            break;
        }
    }
}

static void sys_lock(void) {
    *SYS_REGLCTL = 0u;
}

static void wdt_wait_sync(void) {
    for (uint32_t i = 0u; i < 200000u; ++i) {
        if ((*WDT_CTL & (1u << 30)) == 0u) {
            break;
        }
    }
}

static void safety_wdt_arm(void) {
    sys_unlock();
    *CLK_APBCLK0 |= 1u;
    *CLK_CLKSEL1 = (*CLK_CLKSEL1 & ~3u) | 3u;
    wdt_wait_sync();
    *WDT_ALTCTL = 0u;
    *WDT_CTL = (7u << 8) | (1u << 7) | (1u << 1);
    wdt_wait_sync();
    *WDT_RSTCNT = WDT_RSTCNT_KEY;
    *WDT_LAST_KICK_MS = *SYS_TICK_MS - 500u;
    *WDT_POLL_CNT = 0u;
    sys_lock();
}

static void safety_wdt_disarm(void) {
    sys_unlock();
    if ((*CLK_APBCLK0 & 1u) != 0u) {
        wdt_wait_sync();
        *WDT_CTL = 0u;
        wdt_wait_sync();
    }
    sys_lock();
}

static void safety_wdt_feed(volatile SafetyMailbox *mb, uint32_t force) {
    if ((*WDT_CTL & (1u << 7)) == 0u) {
        return;
    }
    uint32_t now_ms = *SYS_TICK_MS;
    if (!force) {
        if ((uint32_t)(now_ms - *WDT_LAST_KICK_MS) < 500u) {
            uint32_t p = *WDT_POLL_CNT + 1u;
            *WDT_POLL_CNT = p;
            if (p < 16384u) {
                return;
            }
        }
    }
    *WDT_RSTCNT = WDT_RSTCNT_KEY;
    *WDT_LAST_KICK_MS = now_ms;
    *WDT_POLL_CNT = 0u;
    mb->wdt_kicks++;
    mailbox_seal(mb);
}

static void p3_atomic_timer_reset(void) {
    uint32_t primask;
    __asm volatile ("mrs %0, primask\n\tcpsid i" : "=r"(primask) :: "memory");
    *GIF_TICK_MS = 0u;
    *GIF_TIMER_EXPIRED = 0u;
    *TMR1_TICK_FLAG = 0u;
    __asm volatile ("msr primask, %0" :: "r"(primask) : "memory");
    (*P3_PATCH2_FRAMES)++;
}

static uint32_t p4_fingerprint(const uint8_t *p, uint32_t sz) {
    uint32_t h = 0x811C9DC5u ^ sz;
    uint32_t head = (sz < 16u) ? sz : 16u;
    for (uint32_t i = 0u; i < head; ++i) {
        h = (h * 33u) ^ p[i];
    }
    uint32_t tail_start = (sz > 16u) ? (sz - 16u) : 0u;
    for (uint32_t i = tail_start; i < sz; ++i) {
        h = (h * 33u) ^ p[i];
    }
    return h;
}

static int p4_skip_subblocks(const uint8_t *p, uint32_t gif_size, uint32_t *pos_io) {
    uint32_t pos = *pos_io;
    while (pos < gif_size) {
        uint32_t sz = p[pos++];
        if (sz == 0u) {
            *pos_io = pos;
            return 1;
        }
        if (pos + sz > gif_size) {
            return 0;
        }
        pos += sz;
    }
    return 0;
}

static int p4_build_index(
    volatile P4IndexCache *cache,
    uint32_t gif_ptr,
    uint32_t gif_size,
    uint32_t spim_gen
) {
    cache->magic = 0u;
    if (gif_ptr == 0u || gif_size < 14u) {
        return 0;
    }

    const uint8_t *p = (const uint8_t *)gif_ptr;
    if (p[0] != 'G' || p[1] != 'I' || p[2] != 'F' || p[3] != '8'
        || (p[4] != '7' && p[4] != '9') || p[5] != 'a') {
        return 0;
    }

    uint16_t w = (uint16_t)p[6] | ((uint16_t)p[7] << 8);
    uint16_t h = (uint16_t)p[8] | ((uint16_t)p[9] << 8);
    uint8_t packed = p[10];
    uint32_t gct = ((packed & 0x80u) != 0u) ? (3u << ((packed & 7u) + 1u)) : 0u;
    uint32_t header_len = 13u + gct;
    if (header_len >= gif_size) {
        return 0;
    }

    uint32_t pos = header_len;
    uint32_t n = 0u;
    uint32_t has_gce = 0u;
    uint32_t gce_off = 0u;
    uint8_t cur_disp = 0u;
    uint16_t cur_delay = 10u;

    while (pos < gif_size) {
        uint8_t b = p[pos++];
        if (b == 0x3Bu) {
            break;
        } else if (b == 0x21u) {
            if (pos >= gif_size) {
                return 0;
            }
            uint8_t label = p[pos++];
            if (label == 0xF9u) {
                if (pos + 5u <= gif_size && p[pos] == 4u) {
                    if (!has_gce) {
                        gce_off = pos - 2u;
                        has_gce = 1u;
                    }
                    cur_disp = (uint8_t)((p[pos + 1u] >> 2) & 7u);
                    uint16_t d = (uint16_t)p[pos + 2u] | ((uint16_t)p[pos + 3u] << 8);
                    cur_delay = (d == 0u) ? 10u : d;
                }
                if (!p4_skip_subblocks(p, gif_size, &pos)) {
                    return 0;
                }
            } else if (label == 0x01u || label == 0xFEu || label == 0xFFu) {
                if (!p4_skip_subblocks(p, gif_size, &pos)) {
                    return 0;
                }
            } else {
                return 0;
            }
        } else if (b == 0x2Cu) {
            if (n >= P4_MAX_FRAMES || pos + 9u > gif_size) {
                return 0;
            }
            uint32_t cur_img_off = pos - 1u;
            uint8_t ip = p[pos + 8u];
            pos += 9u;

            uint8_t flags = 0u;
            if ((ip & 0x80u) != 0u) {
                flags |= 1u;
                uint32_t lct = 3u << ((ip & 7u) + 1u);
                if (pos + lct > gif_size) {
                    return 0;
                }
                pos += lct;
            }

            if (pos >= gif_size) {
                return 0;
            }
            pos += 1u;  /* LZW minimum code size */
            if (!p4_skip_subblocks(p, gif_size, &pos)) {
                return 0;
            }

            cache->frame_off[n] = has_gce ? gce_off : cur_img_off;
            cache->img_off[n] = cur_img_off;
            cache->frame_delay[n] = has_gce ? cur_delay : 10u;
            cache->frame_disp[n] = has_gce ? cur_disp : 0u;
            cache->frame_flags[n] = flags;
            n++;
            has_gce = 0u;
            cur_disp = 0u;
            cur_delay = 10u;
        } else {
            return 0;
        }
    }

    if (n == 0u) {
        return 0;
    }

    cache->gif_ptr = gif_ptr;
    cache->gif_size = gif_size;
    cache->header_len = header_len;
    cache->num_frames = n;
    cache->width = w;
    cache->height = h;
    cache->spim_inval_gen = spim_gen;
    cache->fingerprint = p4_fingerprint(p, gif_size);
    cache->magic = P4_CACHE_MAGIC;
    (*P4_INDEX_BUILDS)++;
    return 1;
}

__attribute__((section(".text.entry"), used))
int p4_vstream_get_data(void *p, const uint8_t **ppData, uint32_t numBytes, uint32_t off) {
    const P4StreamCtx *ctx = (const P4StreamCtx *)p;
    if (off < ctx->header_len) {
        uint32_t avail = ctx->header_len - off;
        if (numBytes > avail) {
            numBytes = avail;
        }
        *ppData = ctx->gif_base + off;
        return (int)numBytes;
    }

    uint32_t rel = off - ctx->header_len;
    uint32_t phys_off = ctx->target_off + rel;
    if (phys_off < ctx->target_off || phys_off >= ctx->gif_size) {
        return 0;
    }
    uint32_t avail = ctx->gif_size - phys_off;
    if (numBytes > avail) {
        numBytes = avail;
    }
    *ppData = ctx->gif_base + phys_off;
    return (int)numBytes;
}

__attribute__((section(".text.entry"), used))
void safety_boot_init_and_spim_init(void) {
    *P3_PERF_ACTIVE = 0u;
    *P3_PATCH2_FRAMES = 0u;
    *P3_PATCH3A_CALLS = 0u;
    *P3_PATCH3A_BYTES = 0u;
    *P4_INDEX_BUILDS = 0u;
    *P4_FAST_FRAMES = 0u;
    *P4_FALLBACK_FRAMES = 0u;
    ((volatile P4IndexCache *)P4_INDEX_ADDR)->magic = 0u;

    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    uint32_t rststs = *SYS_RSTSTS;

    if (!mailbox_valid(mb)) {
        mb->safe_mode = 0u;
        mb->boot_fail_count = 0u;
        mb->last_fault_kind = FAULT_NONE;
        mb->fault_pc = 0u;
        mb->fault_lr = 0u;
        mb->fault_cfsr = 0u;
        mb->fault_hfsr = 0u;
        mb->fault_bfar = 0u;
        mb->fault_mmfar = 0u;
    } else {
        if (mb->safe_mode != 0u) {
            mb->safe_mode = 1u;
        } else if ((rststs & (1u << 2)) != 0u) {
            mb->safe_mode = 1u;
            mb->last_fault_kind = FAULT_WDT_RESET;
        } else if (mb->last_fault_kind == FAULT_HARDFAULT) {
            mb->safe_mode = 1u;
        } else if (mb->boot_fail_count >= 3u) {
            mb->safe_mode = 1u;
            mb->last_fault_kind = FAULT_BOOT_LIMIT;
        }
    }

    sys_unlock();
    *SYS_RSTSTS = rststs;
    sys_lock();

    mb->last_rststs = rststs;
    mb->wdt_kicks = 0u;
    mb->spim_inval_count = 0u;
    mb->boot_healthy = 0u;

    if (mb->safe_mode == 0u) {
        mb->boot_fail_count++;
        mailbox_seal(mb);
        safety_wdt_arm();
    } else {
        mailbox_seal(mb);
        safety_wdt_disarm();
    }

    FN_SPIM_INIT();
}

__attribute__((section(".text.entry"), used))
void safety_hardfault_handler(uint32_t *frame, uint32_t exc_return) {
    (void)exc_return;
    __asm volatile ("cpsid i" ::: "memory");
    *P3_PERF_ACTIVE = 0u;
    ((volatile P4IndexCache *)P4_INDEX_ADDR)->magic = 0u;

    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    uint32_t faddr = (uint32_t)frame;
    if (faddr >= 0x20000000u && faddr <= 0x2001FFE0u && (faddr & 3u) == 0u) {
        mb->fault_lr = frame[5];
        mb->fault_pc = frame[6];
    } else {
        mb->fault_lr = 0xFFFFFFFFu;
        mb->fault_pc = 0xFFFFFFFFu;
    }

    mb->fault_cfsr = *SCB_CFSR;
    mb->fault_hfsr = *SCB_HFSR;
    mb->fault_mmfar = *SCB_MMFAR;
    mb->fault_bfar = *SCB_BFAR;
    mb->safe_mode = 1u;
    mb->last_fault_kind = FAULT_HARDFAULT;
    mb->boot_healthy = 0u;
    mailbox_seal(mb);

    safety_wdt_disarm();
    __asm volatile ("dsb sy" ::: "memory");
    *SCB_AIRCR = 0x05FA0004u;
    for (;;) {
        __asm volatile ("nop");
    }
}

__attribute__((section(".text.entry"), used))
uint32_t safety_splash_show_gif(uint32_t ptr, uint32_t sz, uint32_t mode) {
    *P3_PERF_ACTIVE = 0u;
    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    if (mailbox_valid(mb) && mb->safe_mode == 0u) {
        safety_wdt_feed(mb, 0u);
    }
    return FN_SHOW_GIF(ptr, sz, mode);
}

__attribute__((section(".text.entry"), used))
void safety_mainloop_hook(void) {
    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    if (mailbox_valid(mb)) {
        if (mb->boot_healthy == 0u) {
            mb->boot_healthy = 1u;
            mb->boot_fail_count = 0u;
            mailbox_seal(mb);
        }
        if (mb->safe_mode == 0u) {
            *P3_PERF_ACTIVE = P3_PERF_MAGIC;
            safety_wdt_feed(mb, 0u);
        } else {
            *P3_PERF_ACTIVE = 0u;
        }
    } else {
        *P3_PERF_ACTIVE = 0u;
    }

    uint8_t pending = *UART_PKT_PENDING;
    if (pending == 0u) {
        return;
    }

    uint8_t slot = *UART_PKT_RD_IDX;
    if (slot < 4u) {
        const volatile uint8_t *pkt = (const volatile uint8_t *)(UART_PKT_RING + (uint32_t)slot * 68u);
        if (pkt[2] == 0xFAu && pkt[3] == 0x00u) {
            *P3_PERF_ACTIVE = 0u;
            ((volatile P4IndexCache *)P4_INDEX_ADDR)->magic = 0u;
            safety_wdt_disarm();
            if (mailbox_valid(mb)) {
                mb->safe_mode = 0u;
                mb->boot_fail_count = 0u;
                mb->last_fault_kind = FAULT_NONE;
                mailbox_seal(mb);
            }
        }
    }

    FN_UART_ISP();
}

__attribute__((section(".text.entry"), used))
void safety_spim_pre_dmm(void) {
    ((volatile P4IndexCache *)P4_INDEX_ADDR)->magic = 0u;
    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    if (!mailbox_valid(mb) || mb->safe_mode != 0u) {
        return;
    }

    *SPIM_CTL1 |= (1u << 3);
    for (uint32_t i = 0u; i < 1000u; ++i) {
        if ((*SPIM_CTL1 & (1u << 3)) == 0u) {
            break;
        }
    }
    __asm volatile ("dsb sy\n\tisb sy" ::: "memory");

    mb->spim_inval_count++;
    mailbox_seal(mb);
    safety_wdt_feed(mb, 1u);
}

/* Phase 4 Unified Show_GIF Step Hook at 0x08172 (O(1) Indexed Stream + Dual-Gate Fallback) */
__attribute__((section(".text.entry"), used))
void p4_show_gif_step(uint32_t gif_ptr, uint32_t gif_size, uint32_t *img_info, uint32_t idx) {
    *GIF_FRAME_IDX = idx + 1u;

    if (*P3_PERF_ACTIVE != P3_PERF_MAGIC) {
        (*P4_FALLBACK_FRAMES)++;
        FN_GUI_GIF_GET_IMAGE_INFO(gif_ptr, gif_size, img_info, idx);
        if (img_info[4] == 0u) {
            img_info[4] = 10u;
        }
        (void)FN_GUI_GIF_DRAW_SUB(gif_ptr, gif_size, 0, 0, (int)idx);
        *TMR1_TICK_FLAG = 0u;
        *GIF_TIMER_EXPIRED = 0u;
        return;
    }

    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    uint32_t spim_gen = mb->spim_inval_count;
    volatile P4IndexCache *cache = (volatile P4IndexCache *)P4_INDEX_ADDR;

    if (cache->magic != P4_CACHE_MAGIC
        || cache->gif_ptr != gif_ptr
        || cache->gif_size != gif_size
        || cache->spim_inval_gen != spim_gen
        || cache->fingerprint != p4_fingerprint((const uint8_t *)gif_ptr, gif_size)) {
        (void)p4_build_index(cache, gif_ptr, gif_size, spim_gen);
    }

    if (cache->magic == P4_CACHE_MAGIC && idx < cache->num_frames) {
        int draw_index = 0;
        uint32_t target_off = cache->frame_off[idx];
        int can_fast = 1;

        if (cache->frame_disp[idx] == 2u && idx > 0u) {
            if ((cache->frame_flags[idx - 1u] & 1u) != 0u && (cache->frame_flags[idx] & 1u) == 0u) {
                can_fast = 0;
            } else {
                draw_index = 1;
                target_off = cache->img_off[idx - 1u];
            }
        }

        if (can_fast) {
            img_info[4] = (uint32_t)cache->frame_delay[idx];
            p3_atomic_timer_reset();
            P4StreamCtx ctx;
            ctx.gif_base = (const uint8_t *)gif_ptr;
            ctx.gif_size = gif_size;
            ctx.header_len = cache->header_len;
            ctx.target_off = target_off;
            (void)FN_GUI_GIF_DRAW_SUB_EX(p4_vstream_get_data, &ctx, 0, 0, draw_index);
            (*P4_FAST_FRAMES)++;
            return;
        }
    }

    (*P4_FALLBACK_FRAMES)++;
    FN_GUI_GIF_GET_IMAGE_INFO(gif_ptr, gif_size, img_info, idx);
    if (img_info[4] == 0u) {
        img_info[4] = 10u;
    }
    p3_atomic_timer_reset();
    (void)FN_GUI_GIF_DRAW_SUB(gif_ptr, gif_size, 0, 0, (int)idx);
}

/* Phase 3 Patch 3A: SPI2 8-Level Hardware TX FIFO Burst in Normal Mode */
__attribute__((section(".text.entry"), used))
void p3_lcd_write_data_multiple(const uint8_t *pData, int numBytes) {
    if (*P3_PERF_ACTIVE != P3_PERF_MAGIC) {
        FN_LCD_WDM_STOCK(pData, numBytes);
        return;
    }

    *GPIO_PB14_DC = 1u;
    *GPIO_PB12_CS = 0u;

    if (numBytes > 0) {
        uint32_t rem = (uint32_t)numBytes;
        const uint8_t *p = pData;
        (*P3_PATCH3A_CALLS)++;
        *P3_PATCH3A_BYTES += rem;
        do {
            while ((*SPI2_STATUS & (1u << 17)) != 0u) {
            }
            *SPI2_TX = *p++;
        } while (--rem != 0u);
        __asm volatile ("dsb sy\n\tnop" ::: "memory");
        while ((*SPI2_STATUS & ((1u << 0) | (1u << 16))) != (1u << 16)) {
        }
        *GPIO_PB12_CS = 1u;
        *SPI2_FIFOCTL |= (1u << 8);
        *SPI2_STATUS = (1u << 11);
        return;
    }

    *GPIO_PB12_CS = 1u;
}
"""


def build_p4():
    stock = load_stock()
    os.makedirs(BUILD_DIR, exist_ok=True)

    cave_bin, syms = compile_cave(
        [("trampoline.S", TRAMPOLINE_S), ("safety_p4.c", SAFETY_P4_C)],
        base_addr=CAVE_BASE,
    )

    required_syms = [
        "safety_boot_init_and_spim_init",
        "safety_hardfault_handler",
        "safety_splash_show_gif",
        "safety_mainloop_hook",
        "safety_spim_dmm_trampoline",
        "safety_spim_pre_dmm",
        "p4_show_gif_step",
        "p4_vstream_get_data",
        "p3_lcd_write_data_multiple",
    ]
    for s in required_syms:
        assert s in syms, f"Missing compiled symbol: {s}"

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.skipdata = True
    insns = list(md.disasm(cave_bin, CAVE_BASE))
    bad_blx = [ins for ins in insns if ins.mnemonic == "blx" and ins.op_str.startswith("#")]
    assert not bad_blx, f"Illegal immediate BLX in cave: {[(hex(i.address), i.op_str) for i in bad_blx]}"

    tail_b = bytes.fromhex("28e0")
    tail_insns = list(md.disasm(tail_b, 0x08176))
    assert len(tail_insns) == 1 and tail_insns[0].mnemonic == "b"
    assert int(tail_insns[0].op_str.lstrip("#"), 0) == 0x081CA, f"Unexpected tail branch: {tail_insns[0]}"

    patches = [
        (
            HOOK_SITES["hardfault_lit"][0],
            HOOK_SITES["hardfault_lit"][1],
            struct.pack("<I", syms["safety_hardfault_handler"] | 1),
            "HardFault_Handler literal pool target",
        ),
        (
            HOOK_SITES["lcd_wdm_vtable"][0],
            HOOK_SITES["lcd_wdm_vtable"][1],
            struct.pack("<I", syms["p3_lcd_write_data_multiple"] | 1),
            "LCD_X_Config PortAPI LCD_WriteDataMultiple pointer",
        ),
        (
            HOOK_SITES["splash_show_gif"][0],
            HOOK_SITES["splash_show_gif"][1],
            encode_thumb_bl(HOOK_SITES["splash_show_gif"][0], syms["safety_splash_show_gif"]),
            "Splash Show_GIF WDT feed + P3/P4 gate off hook",
        ),
        (
            HOOK_SITES["mainloop_isp_poll"][0],
            HOOK_SITES["mainloop_isp_poll"][1],
            encode_thumb_bl(HOOK_SITES["mainloop_isp_poll"][0], syms["safety_mainloop_hook"]),
            "Main loop heartbeat, perf dual-gate unlock, & LDROM WDT disarm",
        ),
        (
            HOOK_SITES["spim_dmm_tail"][0],
            HOOK_SITES["spim_dmm_tail"][1],
            encode_thumb_bl(HOOK_SITES["spim_dmm_tail"][0], syms["safety_spim_dmm_trampoline"]),
            "SPIM_EnterDirectMapMode CDINVAL trampoline",
        ),
        (
            HOOK_SITES["show_gif_step"][0],
            HOOK_SITES["show_gif_step"][1],
            encode_thumb_bl(HOOK_SITES["show_gif_step"][0], syms["p4_show_gif_step"]) + tail_b,
            "Patch 4 unified Show_GIF step hook (O(1) index + virtual stream + fallback)",
        ),
        (
            HOOK_SITES["main_spim_init"][0],
            HOOK_SITES["main_spim_init"][1],
            encode_thumb_bl(HOOK_SITES["main_spim_init"][0], syms["safety_boot_init_and_spim_init"]),
            "Boot Safety Core + SPIM_Init hook",
        ),
    ]

    patched = apply_patch(stock, patches=patches, cave_base=CAVE_BASE, cave_bytes=cave_bin)

    allowed_ranges = [
        (addr, addr + len(old)) for addr, old in HOOK_SITES.values()
    ] + [
        (len(stock), CAVE_BASE + len(cave_bin)),
    ]

    audit = static_audit(stock, patched, allowed_ranges=allowed_ranges, verbose=True)

    with open(OUT_BIN, "wb") as f:
        f.write(patched)

    meta = {
        "cave_base": CAVE_BASE,
        "cave_size": len(cave_bin),
        "mailbox_addr": MAILBOX_ADDR,
        "p3_perf_active_addr": P3_PERF_ACTIVE_ADDR,
        "p3_perf_magic": f"0x{P3_PERF_MAGIC:08X}",
        "p4_index_addr": P4_INDEX_ADDR,
        "p4_cache_magic": f"0x{P4_CACHE_MAGIC:08X}",
        "hooks": {
            name: {
                "addr": f"0x{addr:05X}",
                "old_hex": old.hex(),
                "new_hex": patched[addr : addr + len(old)].hex(),
            }
            for name, (addr, old) in HOOK_SITES.items()
        },
        "symbols": {k: f"0x{v:08X}" for k, v in sorted(syms.items()) if k in required_syms},
        "frozen_safety_ranges": [
            {"name": n, "start": f"0x{s:05X}", "end": f"0x{e:05X}"} for n, s, e in FROZEN_SAFETY_RANGES
        ],
        "audit": {
            "size": audit["size"],
            "sum16": f"0x{audit['sum16']:04X}",
            "sha256": audit["sha256"],
            "diffs": [[f"0x{s:05X}", f"0x{e:05X}"] for s, e in audit["diffs"]],
        },
    }
    with open(OUT_META, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    print(f"Built {OUT_BIN} (cave={len(cave_bin)} B) and {OUT_META}")
    for k in required_syms:
        print(f"  sym {k:34s} = 0x{syms[k]:08X}")
    return patched, meta


if __name__ == "__main__":
    build_p4()
