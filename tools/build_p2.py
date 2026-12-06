#!/usr/bin/env python3
"""Phase 2 Builder: Safety Core (WDT + Auto Safe Mode + Zero-Race LDROM) + Patch 1 (SPIM Cache Invalidate)."""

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
OUT_BIN = os.path.join(BUILD_DIR, "k360_p2_safety_spim.bin")
OUT_META = os.path.join(BUILD_DIR, "k360_p2_meta.json")

MAILBOX_ADDR = 0x2001FF00
MAILBOX_MAGIC = 0x4B333630  # "K360"
MAILBOX_INV_MAGIC = 0xB4CCC9CF  # ~MAILBOX_MAGIC

# Exact verified stock bytes at the 5 hook sites
HOOK_SITES = {
    "hardfault_lit": (0x0022C, bytes.fromhex("f55d0000")),
    "splash_show_gif": (0x06E3C, bytes.fromhex("01f050f9")),
    "mainloop_isp_poll": (0x06E4C, bytes.fromhex("01f05afe")),
    "spim_dmm_tail": (0x075EE, bytes.fromhex("236000bf")),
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

SAFETY_P2_C = r"""
typedef unsigned int uint32_t;
typedef unsigned char uint8_t;

#define MAILBOX_ADDR      0x2001FF00u
#define MAILBOX_MAGIC     0x4B333630u
#define MAILBOX_INV_MAGIC 0xB4CCC9CFu
#define MAILBOX_XOR_SALT  0xA55A5AA5u

#define SYS_TICK_MS       ((volatile uint32_t *)0x20000420u)
#define WDT_LAST_KICK_MS  ((volatile uint32_t *)0x2001FF40u)
#define WDT_POLL_CNT      ((volatile uint32_t *)0x2001FF44u)

/* M481 Peripheral MMIO */
#define SYS_RSTSTS        ((volatile uint32_t *)0x40000004u)
#define SYS_REGLCTL       ((volatile uint32_t *)0x40000100u)
#define CLK_APBCLK0       ((volatile uint32_t *)0x40000208u)
#define CLK_CLKSEL1       ((volatile uint32_t *)0x40000214u)
#define SPIM_CTL1         ((volatile uint32_t *)0x40007004u)
#define WDT_CTL           ((volatile uint32_t *)0x40040000u)
#define WDT_ALTCTL        ((volatile uint32_t *)0x40040004u)
#define WDT_RSTCNT        ((volatile uint32_t *)0x40040008u)
#define WDT_RSTCNT_KEY    0x00005AA5u
#define SCB_CFSR          ((volatile uint32_t *)0xE000ED28u)
#define SCB_HFSR          ((volatile uint32_t *)0xE000ED2Cu)
#define SCB_MMFAR         ((volatile uint32_t *)0xE000ED34u)
#define SCB_BFAR          ((volatile uint32_t *)0xE000ED38u)
#define SCB_AIRCR         ((volatile uint32_t *)0xE000ED0Cu)

/* Stock Firmware Entry Points (LSB=1 enforces Thumb BLX/BX) */
#define FN_SPIM_INIT      ((void (*)(void))0x0000EEB1u)
#define FN_UART_ISP       ((void (*)(void))0x00008B05u)
#define FN_SHOW_GIF       ((uint32_t (*)(uint32_t, uint32_t, uint32_t))0x000080E1u)

/* Stock UART Packet Ring Buffer SRAM Locations */
#define UART_PKT_PENDING  ((volatile uint8_t *)0x2000032Cu)
#define UART_PKT_RD_IDX   ((volatile uint8_t *)0x20000335u)
#define UART_PKT_RING     0x20000738u

#define FAULT_NONE        0u
#define FAULT_WDT_RESET   1u
#define FAULT_HARDFAULT   2u
#define FAULT_BOOT_LIMIT  3u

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
    *CLK_CLKSEL1 = (*CLK_CLKSEL1 & ~3u) | 3u;  /* WDTSEL = LIRC (10 kHz) */
    wdt_wait_sync();
    *WDT_ALTCTL = 0u;  /* RSTDSEL = 0 (1026 LIRC cycles) */
    /* TOUTSEL=7 (2^18 ticks ~26.2s), WDTEN=1, RSTEN=1 (bit 0 unused on M480) */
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

__attribute__((section(".text.entry"), used))
void safety_boot_init_and_spim_init(void) {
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
        } else if ((rststs & (1u << 2)) != 0u) {  /* SYS_RSTSTS_WDTRF */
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
    *SYS_RSTSTS = rststs;  /* W1C clear reset flags */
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
    *SCB_AIRCR = 0x05FA0004u;  /* VECTKEY | SYSRESETREQ */
    for (;;) {
        __asm volatile ("nop");
    }
}

__attribute__((section(".text.entry"), used))
uint32_t safety_splash_show_gif(uint32_t ptr, uint32_t sz, uint32_t mode) {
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
            safety_wdt_feed(mb, 0u);
        }
    }

    uint8_t pending = *UART_PKT_PENDING;
    if (pending == 0u) {
        return;
    }

    uint8_t slot = *UART_PKT_RD_IDX;
    if (slot < 4u) {
        const volatile uint8_t *pkt = (const volatile uint8_t *)(UART_PKT_RING + (uint32_t)slot * 68u);
        if (pkt[2] == 0xFAu && pkt[3] == 0x00u) {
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
    volatile SafetyMailbox *mb = (volatile SafetyMailbox *)MAILBOX_ADDR;
    if (!mailbox_valid(mb) || mb->safe_mode != 0u) {
        return;
    }

    *SPIM_CTL1 |= (1u << 3);  /* SPIM_CTL1_CDINVAL_Msk before DMM enable */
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
"""


def build_p2():
    stock = load_stock()
    os.makedirs(BUILD_DIR, exist_ok=True)

    cave_bin, syms = compile_cave(
        [("trampoline.S", TRAMPOLINE_S), ("safety_p2.c", SAFETY_P2_C)],
        base_addr=CAVE_BASE,
    )

    required_syms = [
        "safety_boot_init_and_spim_init",
        "safety_hardfault_handler",
        "safety_splash_show_gif",
        "safety_mainloop_hook",
        "safety_spim_dmm_trampoline",
        "safety_spim_pre_dmm",
    ]
    for s in required_syms:
        assert s in syms, f"Missing compiled symbol: {s}"

    # Verify clean Thumb-2 code in cave with zero immediate BLX ARM switches
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.skipdata = True
    insns = list(md.disasm(cave_bin, CAVE_BASE))
    bad_blx = [ins for ins in insns if ins.mnemonic == "blx" and ins.op_str.startswith("#")]
    assert not bad_blx, f"Illegal immediate BLX in cave: {[(hex(i.address), i.op_str) for i in bad_blx]}"

    patches = [
        (
            HOOK_SITES["hardfault_lit"][0],
            HOOK_SITES["hardfault_lit"][1],
            struct.pack("<I", syms["safety_hardfault_handler"] | 1),
            "HardFault_Handler literal pool target",
        ),
        (
            HOOK_SITES["splash_show_gif"][0],
            HOOK_SITES["splash_show_gif"][1],
            encode_thumb_bl(HOOK_SITES["splash_show_gif"][0], syms["safety_splash_show_gif"]),
            "Splash Show_GIF WDT feed hook",
        ),
        (
            HOOK_SITES["mainloop_isp_poll"][0],
            HOOK_SITES["mainloop_isp_poll"][1],
            encode_thumb_bl(HOOK_SITES["mainloop_isp_poll"][0], syms["safety_mainloop_hook"]),
            "Main loop heartbeat & LDROM WDT disarm hook",
        ),
        (
            HOOK_SITES["spim_dmm_tail"][0],
            HOOK_SITES["spim_dmm_tail"][1],
            encode_thumb_bl(HOOK_SITES["spim_dmm_tail"][0], syms["safety_spim_dmm_trampoline"]),
            "SPIM_EnterDirectMapMode CDINVAL trampoline",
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
    build_p2()
