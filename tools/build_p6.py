#!/usr/bin/env python3
"""Phase 6 Builder: Hardware PDMA Ping-Pong Double Buffer + Single-Window Streaming + Inline LZW + 10 MB Slot."""

import json
import os
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from patch_framework import (
    FROZEN_SAFETY_RANGES,
    apply_patch,
    compile_cave,
    encode_thumb_b_w,
    encode_thumb_bl,
    load_stock,
    static_audit,
)

CAVE_BASE = 0x0002D000
BUILD_DIR = "/root/k360-fw-patch/build"
OUT_BIN = os.path.join(BUILD_DIR, "k360_p6_pdma_lzw.bin")
OUT_META = os.path.join(BUILD_DIR, "k360_p6_meta.json")

MAILBOX_ADDR = 0x2001FF00
P3_PERF_ACTIVE_ADDR = 0x2001FF48
P3_PERF_MAGIC = 0xA55A0001
P4_INDEX_ADDR = 0x2001B000
P4_CACHE_MAGIC = 0x50344958  # "P4IX"
P4_MAX_FRAMES = 1024

# Disjoint High-SRAM layout (P4IndexCache spans 0x2001B000..0x2001E020)
P6_ROW_BUF_0_ADDR = 0x2001E200  # 640 B (320 * 2) Ping buffer
P6_ROW_BUF_1_ADDR = 0x2001E500  # 640 B (320 * 2) Pong buffer
P5_PAL_BUF_ADDR = 0x2001EA80    # 512 B (256 * 2) Big-endian RGB565 palette
P5_TELEMETRY_ADDR = 0x2001FF64
P6_TELEMETRY_ADDR = 0x2001FF74

CUSTOM_NEW_BASE = 0x08400000
CUSTOM_NEW_MAX_SIZE = 0x009FFFFC  # 10,485,756 B (0x08400000..0x08DFFFFF minus 4B length prefix)

# Exact verified stock bytes at all 10 hook sites (NONE inside FROZEN_SAFETY_RANGES!)
HOOK_SITES = {
    "hardfault_lit": (0x0022C, bytes.fromhex("f55d0000")),
    "upload_erase_loop": (0x00F52, bytes.fromhex("55480068012101eb1046")),
    "draw_from_file_lit": (0x03890, bytes.fromhex("bdc00000")),
    "lcd_wdm_vtable": (0x06ACC, bytes.fromhex("19e10000")),
    "splash_show_gif": (0x06E3C, bytes.fromhex("01f050f9")),
    "mainloop_isp_poll": (0x06E4C, bytes.fromhex("01f05afe")),
    "spim_dmm_tail": (0x075EE, bytes.fromhex("236000bf")),
    "show_gif_step": (0x08172, bytes.fromhex("fbf78ffb2048")),
    "show_profile_custom": (0x0846C, bytes.fromhex("134e301fd0f800903778")),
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

    .global p5_select_custom_slot_trampoline
    .type p5_select_custom_slot_trampoline, %function
p5_select_custom_slot_trampoline:
    push    {r3, lr}
    bl      p5_select_custom_slot
    mov     r6, r0
    ldr.w   r9, [r6, #-4]
    ldrb    r7, [r6]
    pop     {r3, pc}
"""

SAFETY_P6_C = r"""
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned short uint16_t;
typedef short int16_t;
typedef unsigned char uint8_t;

#define MAILBOX_ADDR      0x2001FF00u
#define MAILBOX_MAGIC     0x4B333630u
#define MAILBOX_INV_MAGIC 0xB4CCC9CFu
#define MAILBOX_XOR_SALT  0xA55A5AA5u

#define SYS_TICK_MS       ((volatile uint32_t *)0x20000420u)
#define WDT_LAST_KICK_MS  ((volatile uint32_t *)0x2001FF40u)
#define WDT_POLL_CNT      ((volatile uint32_t *)0x2001FF44u)

/* Phase 3 / 4 / 5 / 6 High SRAM Telemetry + Dual Gate */
#define P3_PERF_MAGIC       0xA55A0001u
#define P3_PERF_ACTIVE      ((volatile uint32_t *)0x2001FF48u)
#define P3_PATCH2_FRAMES    ((volatile uint32_t *)0x2001FF4Cu)
#define P3_PATCH3A_CALLS    ((volatile uint32_t *)0x2001FF50u)
#define P3_PATCH3A_BYTES    ((volatile uint32_t *)0x2001FF54u)
#define P4_INDEX_BUILDS     ((volatile uint32_t *)0x2001FF58u)
#define P4_FAST_FRAMES      ((volatile uint32_t *)0x2001FF5Cu)
#define P4_FALLBACK_FRAMES  ((volatile uint32_t *)0x2001FF60u)
#define P5_FAST_FRAMES      ((volatile uint32_t *)0x2001FF64u)
#define P5_FALLBACK_FRAMES  ((volatile uint32_t *)0x2001FF68u)
#define P5_SPANS_FLUSHED    ((volatile uint32_t *)0x2001FF6Cu)
#define P5_ERASE_BLOCKS     ((volatile uint32_t *)0x2001FF70u)
#define P6_PDMA_XFERS       ((volatile uint32_t *)0x2001FF74u)
#define P6_PDMA_BYTES       ((volatile uint32_t *)0x2001FF78u)
#define P6_FULLFRAME_FRAMES ((volatile uint32_t *)0x2001FF7Cu)
#define P6_LZW_FAST_FRAMES  ((volatile uint32_t *)0x2001FF80u)

#define P4_INDEX_ADDR       0x2001B000u
#define P4_CACHE_MAGIC      0x50344958u
#define P4_MAX_FRAMES       1024u

#define P6_ROW_BUF_0        ((uint16_t *)0x2001E200u)
#define P6_ROW_BUF_1        ((uint16_t *)0x2001E500u)
#define P5_PAL_BUF          ((uint16_t *)0x2001EA80u)
#define P5_MAX_ROW_WIDTH    320u

#define CUSTOM_NEW_BASE     0x08400000u
#define CUSTOM_NEW_PTR      0x08400004u
#define CUSTOM_NEW_MAX_SZ   0x009FFFFCu
#define CUSTOM_LEG_BASE     0x08E00000u
#define CUSTOM_LEG_PTR      0x08E00004u
#define CUSTOM_BANNER_BASE  0x08F00000u
#define CUSTOM_LEG_MAX_SZ   0x000FFFFCu

/* Stock Show_GIF, Upload, emWin, & TMR1 SRAM variables */
#define TMR1_TICK_FLAG      ((volatile uint8_t  *)0x20000081u)
#define GIF_FRAME_IDX       ((volatile uint32_t *)0x200000B4u)
#define GIF_TICK_MS         ((volatile uint32_t *)0x200000B8u)
#define GIF_TIMER_EXPIRED   ((volatile uint32_t *)0x200000BCu)

#define UPLOAD_FLASH_ADDR   ((volatile uint32_t *)0x2000033Cu)
#define UPLOAD_FILE_SIZE    ((volatile uint32_t *)0x20000364u)
#define UPLOAD_STATE        ((volatile uint8_t  *)0x2000036Du)
#define UPLOAD_ACTIVE_FLAG  ((volatile uint8_t  *)0x20000370u)

#define EMWIN_PCONTEXT      (*(uint8_t * volatile *)0x20000490u)
#define EMWIN_APDEVICE      ((uint8_t * volatile *)0x200004A4u)
#define EMWIN_DODRAWBK      (*(volatile uint32_t *)0x200004E4u)
#define GUIDRV_FLEXCOLOR_API_ADDR 0x0002BD10u

/* M481 Peripheral MMIO (Verified against OpenNuvoton/M480BSP) */
#define SYS_RSTSTS          ((volatile uint32_t *)0x40000004u)
#define SYS_REGLCTL         ((volatile uint32_t *)0x40000100u)
#define CLK_AHBCLK          ((volatile uint32_t *)0x40000204u)
#define CLK_APBCLK0         ((volatile uint32_t *)0x40000208u)
#define CLK_CLKSEL1         ((volatile uint32_t *)0x40000214u)
#define GPIO_PB12_CS        ((volatile uint32_t *)0x40004830u)
#define GPIO_PB14_DC        ((volatile uint32_t *)0x40004838u)
#define SPIM_CTL1           ((volatile uint32_t *)0x40007004u)

#define PDMA_DSCT0_CTL      ((volatile uint32_t *)0x40008000u)
#define PDMA_DSCT0_SA       ((volatile uint32_t *)0x40008004u)
#define PDMA_DSCT0_DA       ((volatile uint32_t *)0x40008008u)
#define PDMA_DSCT0_NEXT     ((volatile uint32_t *)0x4000800Cu)
#define PDMA_CHCTL          ((volatile uint32_t *)0x40008400u)
#define PDMA_ABTSTS         ((volatile uint32_t *)0x40008420u)
#define PDMA_TDSTS          ((volatile uint32_t *)0x40008424u)
#define PDMA_CHRST          ((volatile uint32_t *)0x40008460u)
#define PDMA_REQSEL0_3      ((volatile uint32_t *)0x40008480u)
#define PDMA_SPI2_TX        26u
#define PDMA_CTL_SPI2_BASE  0x0C85u  /* DAR_FIX(0x0C00) | TBINTDIS(0x0080) | REQ_SINGLE(0x0004) | OP_BASIC(0x0001) */

#define WDT_CTL             ((volatile uint32_t *)0x40040000u)
#define WDT_ALTCTL          ((volatile uint32_t *)0x40040004u)
#define WDT_RSTCNT          ((volatile uint32_t *)0x40040008u)
#define WDT_RSTCNT_KEY      0x00005AA5u

#define SPI2_PDMACTL        ((volatile uint32_t *)0x4006300Cu)
#define SPI2_FIFOCTL        ((volatile uint32_t *)0x40063010u)
#define SPI2_STATUS         ((volatile uint32_t *)0x40063014u)
#define SPI2_TX             ((volatile uint32_t *)0x40063020u)
#define SPI2_TX_ADDR        0x40063020u

#define SCB_CFSR            ((volatile uint32_t *)0xE000ED28u)
#define SCB_HFSR            ((volatile uint32_t *)0xE000ED2Cu)
#define SCB_MMFAR           ((volatile uint32_t *)0xE000ED34u)
#define SCB_BFAR            ((volatile uint32_t *)0xE000ED38u)
#define SCB_AIRCR           ((volatile uint32_t *)0xE000ED0Cu)

typedef int (*GUI_GET_DATA_FN)(void *p, const uint8_t **ppData, uint32_t numBytes, uint32_t off);
typedef void (*FLEX_SETRECT_FN)(void *pCtx, int x0, int y0, int x1, int y1);
typedef void (*FLEX_WRITEM8_FN)(const uint8_t *pData, int numBytes);

/* Stock Firmware Entry Points (LSB=1 enforces Thumb BLX/BX) */
#define FN_GUI_GIF_DRAW_SUB       ((int (*)(uint32_t, uint32_t, int, int, int))0x000037B5u)
#define FN_GUI_GIF_DRAW_SUB_EX    ((int (*)(GUI_GET_DATA_FN, void *, int, int, int))0x000037D5u)
#define FN_GUI_GIF_GET_IMAGE_INFO ((int (*)(uint32_t, uint32_t, uint32_t *, uint32_t))0x00003895u)
#define FN_LCD_GET_BK_COLOR_IDX   ((uint32_t (*)(void))0x00006265u)
#define FN_LCD_GET_PAL_CONV_TBL   ((const uint32_t *(*)(const void *))0x0000640Du)
#define FN_SPIM_ERASE_BLOCK       ((void (*)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t))0x000075F9u)
#define FN_SHOW_GIF               ((uint32_t (*)(uint32_t, uint32_t, uint32_t))0x000080E1u)
#define FN_UART_ISP               ((void (*)(void))0x00008B05u)
#define FN_GIF_DRAW_FROM_FILE_STK ((int (*)(uint8_t *, const uint8_t *, int, int, int, int))0x0000C0BDu)
#define FN_LCD_WDM_STOCK          ((void (*)(const uint8_t *, int))0x0000E119u)
#define FN_SPIM_INIT              ((void (*)(void))0x0000EEB1u)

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

typedef struct {
    int32_t NumEntries;
    uint8_t HasTrans;
    const uint32_t *pPalEntries;
} GuiLogPalette;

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

static void p6_pdma_disarm(void) {
    *SPI2_PDMACTL = 0u;
    if ((*CLK_AHBCLK & (1u << 1)) != 0u) {
        *PDMA_CHCTL &= ~1u;
        *PDMA_DSCT0_CTL = 0u;
        *PDMA_TDSTS = 1u;
        *PDMA_ABTSTS = 1u;
    }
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
            pos += 1u;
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
    *P5_FAST_FRAMES = 0u;
    *P5_FALLBACK_FRAMES = 0u;
    *P5_SPANS_FLUSHED = 0u;
    *P5_ERASE_BLOCKS = 0u;
    *P6_PDMA_XFERS = 0u;
    *P6_PDMA_BYTES = 0u;
    *P6_FULLFRAME_FRAMES = 0u;
    *P6_LZW_FAST_FRAMES = 0u;
    ((volatile P4IndexCache *)P4_INDEX_ADDR)->magic = 0u;
    p6_pdma_disarm();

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
    p6_pdma_disarm();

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
    p6_pdma_disarm();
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
            p6_pdma_disarm();
        }
    } else {
        *P3_PERF_ACTIVE = 0u;
        p6_pdma_disarm();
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
            p6_pdma_disarm();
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

/* Phase 4 Unified Show_GIF Step Hook at 0x08172 (1024F Index + Dual-Gate Fallback) */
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

static uint16_t bswap16(uint32_t c) {
    return (uint16_t)(((c & 0xFFu) << 8) | ((c >> 8) & 0xFFu));
}

/* ===== Phase 6: Hardware PDMA Channel 0 -> SPI2->TX Helpers ===== */
static void p6_pdma_init(void) {
    if ((*CLK_AHBCLK & (1u << 1)) == 0u) {
        sys_unlock();
        *CLK_AHBCLK |= (1u << 1);  /* CLK_AHBCLK_PDMACKEN */
        sys_lock();
    }
    *PDMA_REQSEL0_3 = (*PDMA_REQSEL0_3 & ~0x7Fu) | PDMA_SPI2_TX;
    *PDMA_DSCT0_DA = SPI2_TX_ADDR;
    *PDMA_DSCT0_NEXT = 0u;
    *PDMA_TDSTS = 1u;
    *PDMA_ABTSTS = 1u;
    *PDMA_CHCTL |= 1u;
}

static void p6_pdma_wait_done(void) {
    while (1) {
        if ((*PDMA_ABTSTS & 1u) != 0u) {
            *PDMA_ABTSTS = 1u;
            *PDMA_TDSTS = 1u;
            *PDMA_DSCT0_CTL = 0u;
            break;
        }
        if ((*PDMA_TDSTS & 1u) != 0u) {
            *PDMA_TDSTS = 1u;
            break;
        }
    }
}

static void p6_pdma_kick(const void *buf, uint32_t len_bytes) {
    *PDMA_TDSTS = 1u;
    *PDMA_ABTSTS = 1u;
    *PDMA_DSCT0_SA = (uint32_t)buf;
    *PDMA_DSCT0_DA = SPI2_TX_ADDR;
    *PDMA_DSCT0_NEXT = 0u;
    __asm volatile ("dsb sy" ::: "memory");
    *PDMA_DSCT0_CTL = PDMA_CTL_SPI2_BASE | ((len_bytes - 1u) << 16);
    *SPI2_PDMACTL |= 1u;  /* SPI_PDMACTL_TXPDMAEN */
    (*P6_PDMA_XFERS)++;
    *P6_PDMA_BYTES += len_bytes;
}

static void p6_pdma_finish_bus(int pdma_in_flight) {
    if (pdma_in_flight) {
        p6_pdma_wait_done();
        *SPI2_PDMACTL &= ~1u;
        __asm volatile ("dsb sy" ::: "memory");
        while ((*SPI2_STATUS & ((1u << 0) | (1u << 16))) != (1u << 16)) {
        }
        *GPIO_PB12_CS = 1u;
        *SPI2_FIFOCTL |= (1u << 8);
        *SPI2_STATUS = (1u << 11);
    }
}

/* ===== Phase 6: Fast Inline Sub-block + Shift-Register GIF LZW Decoder ===== */
typedef struct {
    GUI_GET_DATA_FN pf_get_data;
    void *p_param;
    uint32_t stream_off;
    const uint8_t *blk_ptr;
    uint32_t blk_rem;
    uint32_t sub_rem;
    uint32_t bit_buf;
    uint32_t bit_cnt;
    uint32_t min_code_size;
    uint32_t clear_code;
    uint32_t eoi_code;
    uint32_t code_size;
    uint32_t code_mask;
    uint32_t next_code;
    uint32_t limit;
    int32_t  old_code;
    uint32_t first_char;
    int32_t  num_colors;
    int      hit_eoi;
    uint16_t *prefix;
    uint8_t  *suffix;
    uint8_t  *stack_base;
    uint8_t  *stack_end;
    uint8_t  *sp;
} P6LzwState;

static int p6_lzw_refill_chunk(P6LzwState *s) {
    while (s->blk_rem == 0u) {
        if (s->sub_rem == 0u) {
            const uint8_t *p_len = 0;
            if (s->pf_get_data(s->p_param, &p_len, 1u, s->stream_off) != 1) {
                return 0;
            }
            s->stream_off += 1u;
            uint32_t sl = (uint32_t)(*p_len);
            if (sl == 0u) {
                return 0;
            }
            s->sub_rem = sl;
        }
        const uint8_t *p_data = 0;
        int got = s->pf_get_data(s->p_param, &p_data, s->sub_rem, s->stream_off);
        if (got <= 0) {
            return 0;
        }
        uint32_t ugot = (uint32_t)got;
        s->stream_off += ugot;
        s->sub_rem -= ugot;
        s->blk_ptr = p_data;
        s->blk_rem = ugot;
    }
    return 1;
}

static int p6_lzw_next_code(P6LzwState *s) {
    while (s->bit_cnt < s->code_size) {
        if (s->blk_rem == 0u) {
            if (!p6_lzw_refill_chunk(s)) {
                return -1;
            }
        }
        s->bit_buf |= ((uint32_t)(*s->blk_ptr++)) << s->bit_cnt;
        s->blk_rem--;
        s->bit_cnt += 8u;
    }
    uint32_t code = s->bit_buf & s->code_mask;
    s->bit_buf >>= s->code_size;
    s->bit_cnt -= s->code_size;
    return (int)code;
}

/* Decode next non-empty symbol chain onto s->sp; returns top pixel >= 0, -2 on EOI, -1 on error */
static int p6_lzw_decode_next(P6LzwState *s) {
    uint32_t clr = s->clear_code;
    uint32_t eoi = s->eoi_code;
    uint8_t *sb = s->stack_base;
    uint8_t *se = s->stack_end;
    uint16_t *pre = s->prefix;
    uint8_t *suf = s->suffix;

    for (;;) {
        int raw = p6_lzw_next_code(s);
        if (raw < 0) {
            return -1;
        }
        uint32_t code = (uint32_t)raw;
        if (code == clr) {
            s->code_size = s->min_code_size + 1u;
            s->code_mask = (1u << s->code_size) - 1u;
            s->next_code = clr + 2u;
            s->limit = 1u << s->code_size;
            s->old_code = -1;
            continue;
        }
        if (code == eoi) {
            s->hit_eoi = 1;
            return -2;
        }
        if (s->old_code < 0) {
            if (code >= clr || (int32_t)code >= s->num_colors) {
                return -1;
            }
            s->old_code = (int32_t)code;
            s->first_char = code;
            return (int)code;
        }

        uint32_t nxt = s->next_code;
        uint32_t cur;
        uint8_t *sp = sb;
        if (code == nxt) {
            *sp++ = (uint8_t)s->first_char;
            cur = (uint32_t)s->old_code;
        } else if (code > nxt) {
            return -1;
        } else {
            cur = code;
        }

        while (cur >= clr) {
            if (sp >= se) {
                return -1;
            }
            *sp++ = suf[cur];
            cur = (uint32_t)pre[cur];
        }
        if ((int32_t)cur >= s->num_colors) {
            return -1;
        }
        s->first_char = cur;

        if (nxt < 4096u) {
            pre[nxt] = (uint16_t)s->old_code;
            suf[nxt] = (uint8_t)cur;
            nxt++;
            s->next_code = nxt;
            if (nxt >= s->limit && s->code_size < 12u) {
                s->code_size++;
                s->code_mask = (1u << s->code_size) - 1u;
                s->limit <<= 1;
            }
        }
        s->old_code = (int32_t)code;
        s->sp = sp;
        return (int)cur;
    }
}

/* Phase 6 Draw Hook at 0x03890: PDMA Ping-Pong + Single SetWindow + Inline Fast LZW */
__attribute__((section(".text.entry"), used))
int p6_draw_from_file(
    uint8_t *pContext,
    const uint8_t *pInfo,
    int x0,
    int y0,
    int TransIndex,
    int Disposal
) {
    if (*P3_PERF_ACTIVE != P3_PERF_MAGIC || pContext == 0 || pInfo == 0) {
        (*P5_FALLBACK_FRAMES)++;
        return FN_GIF_DRAW_FROM_FILE_STK(pContext, pInfo, x0, y0, TransIndex, Disposal);
    }

    uint8_t *gui_ctx = EMWIN_PCONTEXT;
    if (gui_ctx == 0 || gui_ctx[0x10] != 0u || *(uint32_t *)(gui_ctx + 0x58u) != 0u) {
        (*P5_FALLBACK_FRAMES)++;
        return FN_GIF_DRAW_FROM_FILE_STK(pContext, pInfo, x0, y0, TransIndex, Disposal);
    }

    uint8_t layer = gui_ctx[0x11];
    uint8_t *pdev = (layer < 4u) ? EMWIN_APDEVICE[layer] : 0;
    if (pdev == 0 || *(uint32_t *)(pdev + 0x0Cu) != GUIDRV_FLEXCOLOR_API_ADDR) {
        (*P5_FALLBACK_FRAMES)++;
        return FN_GIF_DRAW_FROM_FILE_STK(pContext, pInfo, x0, y0, TransIndex, Disposal);
    }

    uint8_t *pflex = *(uint8_t **)(pdev + 0x08u);
    if (pflex == 0) {
        (*P5_FALLBACK_FRAMES)++;
        return FN_GIF_DRAW_FROM_FILE_STK(pContext, pInfo, x0, y0, TransIndex, Disposal);
    }
    FLEX_SETRECT_FN pf_set_rect = *(FLEX_SETRECT_FN *)(pflex + 0xA8u);
    FLEX_WRITEM8_FN pf_write_m8 = *(FLEX_WRITEM8_FN *)(pflex + 0x120u);
    if (pf_set_rect == 0 || pf_write_m8 == 0) {
        (*P5_FALLBACK_FRAMES)++;
        return FN_GIF_DRAW_FROM_FILE_STK(pContext, pInfo, x0, y0, TransIndex, Disposal);
    }

    int32_t xSize = *(const int32_t *)(pInfo + 8);
    int32_t ySize = *(const int32_t *)(pInfo + 12);
    int32_t numColors = *(const int32_t *)(pInfo + 0x14);
    if (xSize <= 0 || xSize > (int32_t)P5_MAX_ROW_WIDTH || ySize <= 0 || numColors <= 0 || numColors > 256) {
        (*P5_FALLBACK_FRAMES)++;
        return FN_GIF_DRAW_FROM_FILE_STK(pContext, pInfo, x0, y0, TransIndex, Disposal);
    }

    GUI_GET_DATA_FN pf_get_data = *(GUI_GET_DATA_FN *)(pContext + 0x08u);
    void *p_param = *(void **)(pContext + 0x0Cu);
    uint32_t orig_off = *(uint32_t *)(pContext + 0x10u);
    const uint8_t *p_code_byte = 0;
    if (pf_get_data(p_param, &p_code_byte, 1u, orig_off) != 1) {
        return 1;
    }
    uint32_t codesize = (uint32_t)(*p_code_byte);
    if (codesize < 2u || codesize > 8u) {
        (*P5_FALLBACK_FRAMES)++;
        return FN_GIF_DRAW_FROM_FILE_STK(pContext, pInfo, x0, y0, TransIndex, Disposal);
    }

    GuiLogPalette log_pal;
    log_pal.NumEntries = numColors;
    log_pal.HasTrans = 0u;
    log_pal.pPalEntries = (const uint32_t *)(pContext + 0x3D08u);
    const uint32_t *pTrans = FN_LCD_GET_PAL_CONV_TBL(&log_pal);
    if (pTrans == 0) {
        return 1;
    }

    uint16_t *pal_be = P5_PAL_BUF;
    for (int32_t i = 0; i < numColors; ++i) {
        pal_be[i] = bswap16(pTrans[i]);
    }
    uint32_t bk_idx = FN_LCD_GET_BK_COLOR_IDX();
    uint16_t bk_be = bswap16(bk_idx);

    P6LzwState lzw;
    lzw.pf_get_data = pf_get_data;
    lzw.p_param = p_param;
    lzw.stream_off = orig_off + 1u;
    lzw.blk_ptr = 0;
    lzw.blk_rem = 0u;
    lzw.sub_rem = 0u;
    lzw.bit_buf = 0u;
    lzw.bit_cnt = 0u;
    lzw.min_code_size = codesize;
    lzw.clear_code = 1u << codesize;
    lzw.eoi_code = lzw.clear_code + 1u;
    lzw.code_size = codesize + 1u;
    lzw.code_mask = (1u << lzw.code_size) - 1u;
    lzw.next_code = lzw.clear_code + 2u;
    lzw.limit = 1u << lzw.code_size;
    lzw.old_code = -1;
    lzw.first_char = 0u;
    lzw.num_colors = numColors;
    lzw.hit_eoi = 0;
    lzw.prefix = (uint16_t *)(pContext + 0x0116u);
    lzw.suffix = (uint8_t *)(pContext + 0x2116u);
    lzw.stack_base = pContext + 0x3116u;
    lzw.stack_end = lzw.stack_base + 3000u;
    lzw.sp = lzw.stack_base;

    int32_t xStart = *(const int32_t *)(pInfo + 0) + (int32_t)x0;
    int32_t yStart = *(const int32_t *)(pInfo + 4) + (int32_t)y0;
    int32_t clip_x0 = *(const int16_t *)(gui_ctx + 8);
    int32_t clip_y0 = *(const int16_t *)(gui_ctx + 10);
    int32_t clip_x1 = *(const int16_t *)(gui_ctx + 12);
    int32_t clip_y1 = *(const int16_t *)(gui_ctx + 14);
    int paint_trans_bg = (Disposal == 2 && EMWIN_DODRAWBK == 1u) ? 1 : 0;
    uint32_t interlace = (uint32_t)(pInfo[0x10] & 0x40u);

    uint32_t wdm_addr = ((uint32_t)p3_lcd_write_data_multiple) | 1u;
    int use_pdma = (((uint32_t)pf_write_m8) == wdm_addr) ? 1 : 0;
    if (use_pdma) {
        p6_pdma_init();
    }

    int full_frame_stream = (
        use_pdma
        && interlace == 0u
        && (TransIndex < 0 || paint_trans_bg)
        && xStart >= clip_x0
        && (xStart + xSize - 1) <= clip_x1
        && yStart >= clip_y0
        && (yStart + ySize - 1) <= clip_y1
    ) ? 1 : 0;

    uint16_t *bufs[2] = { P6_ROW_BUF_0, P6_ROW_BUF_1 };
    int cur = 0;
    int pdma_in_flight = 0;
    uint8_t *sb = lzw.stack_base;

    if (full_frame_stream) {
        pf_set_rect(pflex, xStart, yStart, xStart + xSize - 1, yStart + ySize - 1);
        *GPIO_PB14_DC = 1u;
        *GPIO_PB12_CS = 0u;

        uint32_t row_bytes = (uint32_t)xSize << 1;
        for (int32_t row = 0; row < ySize; ++row) {
            uint16_t *row_be = bufs[cur];
            for (int32_t xi = 0; xi < xSize; ++xi) {
                int c = (lzw.sp > sb) ? (int)(*--lzw.sp) : p6_lzw_decode_next(&lzw);
                if (c < 0) {
                    p6_pdma_finish_bus(pdma_in_flight);
                    *(uint32_t *)(pContext + 0x10u) = lzw.stream_off;
                    if (c == -2) {
                        (*P6_FULLFRAME_FRAMES)++;
                        (*P6_LZW_FAST_FRAMES)++;
                        (*P5_FAST_FRAMES)++;
                        return 0;
                    }
                    return 1;
                }
                row_be[xi] = (c == TransIndex) ? bk_be : pal_be[c];
            }
            if (pdma_in_flight) {
                p6_pdma_wait_done();
            }
            p6_pdma_kick(row_be, row_bytes);
            pdma_in_flight = 1;
            cur ^= 1;
        }

        p6_pdma_finish_bus(pdma_in_flight);
        *(uint32_t *)(pContext + 0x10u) = lzw.stream_off;
        (*P5_SPANS_FLUSHED)++;
        (*P6_FULLFRAME_FRAMES)++;
        (*P6_LZW_FAST_FRAMES)++;
        (*P5_FAST_FRAMES)++;
        return 0;
    }

    /* Fast Path B: Transparent holes, interlaced, or clipped frames (still inline LZW + PDMA for >=16B spans) */
    static const int32_t k_interlace_delta[4] = { 8, 8, 4, 2 };
    static const int32_t k_interlace_start[4] = { 0, 4, 2, 1 };
    int32_t pass = 0;
    int32_t gy = yStart;

    for (int32_t row = 0; row < ySize; ++row) {
        int row_vis = (gy >= clip_y0 && gy <= clip_y1) ? 1 : 0;
        int32_t span_x0 = 0;
        uint32_t span_len = 0u;
        int32_t gx = xStart;
        uint16_t *row_be = bufs[cur];

        for (int32_t xi = 0; xi < xSize; ++xi, ++gx) {
            int c = (lzw.sp > sb) ? (int)(*--lzw.sp) : p6_lzw_decode_next(&lzw);
            if (c < 0) {
                p6_pdma_finish_bus(pdma_in_flight);
                *(uint32_t *)(pContext + 0x10u) = lzw.stream_off;
                if (c == -2) {
                    (*P6_LZW_FAST_FRAMES)++;
                    (*P5_FAST_FRAMES)++;
                    return 0;
                }
                return 1;
            }

            if (row_vis && gx >= clip_x0 && gx <= clip_x1) {
                if (c != TransIndex) {
                    if (span_len == 0u) {
                        span_x0 = gx;
                    }
                    row_be[span_len++] = pal_be[c];
                } else if (paint_trans_bg) {
                    if (span_len == 0u) {
                        span_x0 = gx;
                    }
                    row_be[span_len++] = bk_be;
                } else if (span_len > 0u) {
                    p6_pdma_finish_bus(pdma_in_flight);
                    pdma_in_flight = 0;
                    pf_set_rect(pflex, span_x0, gy, span_x0 + (int)span_len - 1, gy);
                    if (use_pdma && span_len >= 8u) {
                        *GPIO_PB14_DC = 1u;
                        *GPIO_PB12_CS = 0u;
                        p6_pdma_kick(row_be, span_len << 1);
                        pdma_in_flight = 1;
                        cur ^= 1;
                        row_be = bufs[cur];
                    } else {
                        pf_write_m8((const uint8_t *)row_be, (int)(span_len << 1));
                    }
                    (*P5_SPANS_FLUSHED)++;
                    span_len = 0u;
                }
            }
        }

        if (span_len > 0u) {
            p6_pdma_finish_bus(pdma_in_flight);
            pdma_in_flight = 0;
            pf_set_rect(pflex, span_x0, gy, span_x0 + (int)span_len - 1, gy);
            if (use_pdma && span_len >= 8u) {
                *GPIO_PB14_DC = 1u;
                *GPIO_PB12_CS = 0u;
                p6_pdma_kick(row_be, span_len << 1);
                pdma_in_flight = 1;
                cur ^= 1;
            } else {
                pf_write_m8((const uint8_t *)row_be, (int)(span_len << 1));
            }
            (*P5_SPANS_FLUSHED)++;
        }

        if (interlace == 0u) {
            gy += 1;
        } else {
            gy += k_interlace_delta[pass];
            if ((gy - yStart) >= ySize) {
                ++pass;
                if (pass < 4) {
                    gy = yStart + k_interlace_start[pass];
                }
            }
        }
    }

    p6_pdma_finish_bus(pdma_in_flight);
    *(uint32_t *)(pContext + 0x10u) = lzw.stream_off;
    (*P6_LZW_FAST_FRAMES)++;
    (*P5_FAST_FRAMES)++;
    return 0;
}

/* Phase 5 10 MB Expansion Hook at 0x00F52: Remap Flash Base, Bounds Guard, Off-by-1 Fix, Per-Block WDT Kick */
__attribute__((section(".text.entry"), used))
uint32_t p5_upload_erase_blocks(void) {
    if (*UPLOAD_FLASH_ADDR == CUSTOM_LEG_BASE) {
        *UPLOAD_FLASH_ADDR = CUSTOM_NEW_BASE;
    }

    uint32_t base = *UPLOAD_FLASH_ADDR;
    uint32_t size = *UPLOAD_FILE_SIZE;
    uint32_t max_sz = 0u;
    if (base == CUSTOM_NEW_BASE) {
        max_sz = CUSTOM_NEW_MAX_SZ;
    } else if (base == CUSTOM_BANNER_BASE) {
        max_sz = CUSTOM_LEG_MAX_SZ;
    }

    if (size == 0u || size > max_sz) {
        *UPLOAD_STATE = 0xFFu;
        *UPLOAD_ACTIVE_FLAG = 0u;
        return 0u;
    }

    uint32_t num_blocks = (size + 4u + 0xFFFFu) >> 16;
    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    for (uint32_t i = 0u; i < num_blocks; ++i) {
        FN_SPIM_ERASE_BLOCK(base + (i << 16), 0u, 0xD8u, 1u, 1u);
        (*P5_ERASE_BLOCKS)++;
        if (mailbox_valid(mb)) {
            safety_wdt_feed(mb, 1u);
        } else if ((*WDT_CTL & (1u << 7)) != 0u) {
            *WDT_RSTCNT = WDT_RSTCNT_KEY;
        }
    }
    return 1u;
}

/* Phase 5 ShowProfile(1) Hook at 0x0846C: Prefer 10 MB 0x08400004 Slot, Seamless Fallback to Legacy 0x08E00004 */
__attribute__((section(".text.entry"), used))
uint32_t p5_select_custom_slot(void) {
    uint32_t sz = *(volatile uint32_t *)CUSTOM_NEW_BASE;
    uint8_t magic = *(volatile uint8_t *)CUSTOM_NEW_PTR;
    if (sz >= 14u && sz <= CUSTOM_NEW_MAX_SZ && (magic == 'G' || magic == 'B')) {
        return CUSTOM_NEW_PTR;
    }
    return CUSTOM_LEG_PTR;
}
"""


def _encode_thumb16_cbz(src_addr, reg, dst_addr):
    offset = dst_addr - (src_addr + 4)
    assert 0 <= offset <= 126 and (offset & 1) == 0, f"CBZ offset out of range: {offset}"
    i = (offset >> 6) & 1
    imm5 = (offset >> 1) & 0x1F
    hw = 0xB100 | (i << 9) | (imm5 << 3) | (reg & 7)
    return struct.pack("<H", hw)


def _encode_thumb16_b(src_addr, dst_addr):
    offset = dst_addr - (src_addr + 4)
    assert -2048 <= offset <= 2046 and (offset & 1) == 0, f"B offset out of range: {offset}"
    imm11 = (offset >> 1) & 0x7FF
    return struct.pack("<H", 0xE000 | imm11)


def build_p6():
    stock = load_stock()
    os.makedirs(BUILD_DIR, exist_ok=True)

    cave_bin, syms = compile_cave(
        [("trampoline.S", TRAMPOLINE_S), ("safety_p6.c", SAFETY_P6_C)],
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
        "p6_draw_from_file",
        "p5_upload_erase_blocks",
        "p5_select_custom_slot_trampoline",
        "p5_select_custom_slot",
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
    assert int(tail_insns[0].op_str.lstrip("#"), 0) == 0x081CA

    erase_hook_bytes = (
        encode_thumb_bl(0x00F52, syms["p5_upload_erase_blocks"])
        + _encode_thumb16_cbz(0x00F56, 0, 0x00F5A)
        + _encode_thumb16_b(0x00F58, 0x00F7E)
        + _encode_thumb16_b(0x00F5A, 0x010A0)
    )
    assert len(erase_hook_bytes) == 10

    custom_slot_hook = (
        encode_thumb_bl(0x0846C, syms["p5_select_custom_slot_trampoline"])
        + bytes.fromhex("00bf00bf00bf")
    )
    assert len(custom_slot_hook) == 10

    patches = [
        (
            HOOK_SITES["hardfault_lit"][0],
            HOOK_SITES["hardfault_lit"][1],
            struct.pack("<I", syms["safety_hardfault_handler"] | 1),
            "HardFault_Handler literal pool target",
        ),
        (
            HOOK_SITES["upload_erase_loop"][0],
            HOOK_SITES["upload_erase_loop"][1],
            erase_hook_bytes,
            "Patch 5/6 10 MB flash remap, bounds guard, & per-block WDT erase loop",
        ),
        (
            HOOK_SITES["draw_from_file_lit"][0],
            HOOK_SITES["draw_from_file_lit"][1],
            struct.pack("<I", syms["p6_draw_from_file"] | 1),
            "Patch 6 GUI_GIF__DrawFromFile PDMA ping-pong + single SetWindow + inline LZW literal",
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
            "Splash Show_GIF WDT feed + perf/PDMA dual-gate off hook",
        ),
        (
            HOOK_SITES["mainloop_isp_poll"][0],
            HOOK_SITES["mainloop_isp_poll"][1],
            encode_thumb_bl(HOOK_SITES["mainloop_isp_poll"][0], syms["safety_mainloop_hook"]),
            "Main loop heartbeat, perf dual-gate unlock, & LDROM WDT/PDMA disarm",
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
            "Patch 4 Show_GIF 1024-frame O(1) index step hook",
        ),
        (
            HOOK_SITES["show_profile_custom"][0],
            HOOK_SITES["show_profile_custom"][1],
            custom_slot_hook,
            "ShowProfile(1) 10 MB 0x08400004 custom slot selector + legacy fallback",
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
        "p4_max_frames": P4_MAX_FRAMES,
        "p4_cache_magic": f"0x{P4_CACHE_MAGIC:08X}",
        "p6_row_buf_0_addr": P6_ROW_BUF_0_ADDR,
        "p6_row_buf_1_addr": P6_ROW_BUF_1_ADDR,
        "p5_pal_buf_addr": P5_PAL_BUF_ADDR,
        "p5_telemetry_addr": P5_TELEMETRY_ADDR,
        "p6_telemetry_addr": P6_TELEMETRY_ADDR,
        "custom_new_base": f"0x{CUSTOM_NEW_BASE:08X}",
        "custom_new_max_size": CUSTOM_NEW_MAX_SIZE,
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
    build_p6()
