# MSI MPG / MEG CoreLiquid K360 LCD — Custom Firmware & Studio (`Phase 2 → Phase 8`)

> Unlock **10.00 MiB** custom storage, **64 MHz 16-bit PDMA**, **exact 1.000 ms timing (fixing MSI's 2.00× `TMR1` hardware bug)**, **60 FPS LZW-free dirty-rect delta streaming (`K360S` v1)**, and a **brick-proof WDT / HardFault / LDROM Safety Core** on the MSI CoreLiquid K360 2.4" IPS LCD (`Nuvoton M481SIDAE`, 192 MHz Cortex-M4F).

---

## Highlights / 核心特性

- **10× Custom Storage Expansion (`1 MB → 10.00 MiB`)**：将外部 16 MB SPI Flash 自定义槽位从 `0x08E00000`（1 MB）无损重映射至未使用的 `0x08400000..0x08DFFFFF`（`10,485,756 B`），彻底突破 MSI Center 1 MB 上限，并保留旧槽位无缝回退。
- **64 MHz 16-bit SPI2 PDMA + `-O3` LZW 引擎**：在全帧/不透明子框渲染时动态将 SPI2 切换至 PLL 192 MHz / 3 = **64.0 MHz** 与 **16-bit 硬件 PDMA 双缓冲乒乓传输**，单帧全屏 GIF 从原厂 **120.78 ms (8.28 fps)** 提速至 **19.55–20.35 ms (~50 fps)**。
- **根治原厂 `TMR1` 精确 2.00× 加速 Bug（Phase 8）**：
  - 原厂 `TIMER1` 运行在 `12 MHz HIRC` 域，但原厂 `TMR1_IRQHandler`（`0x08738..0x087BA`）末尾清中断标志 `TIMER1->INTSTS = 1` 后仅执行 1 条 `nop`（5.2 ns）即返回，跨时钟域同步未完成导致 Cortex-M4 NVIC 每次 1 ms 中断均**尾链重入两次**，造成高帧率播放精确加速 `2.00×`（20 秒视频实测 10 秒播完）。
  - Phase 8 在向量 #49（`0x000000C4`）接管 `p8_tmr1_irq_handler`，入口检查 `TIF` 并立即清除，返回前有界回读等待清零 + `DSB/ISB`，恢复精确 `1.000 ms` 原速节拍。
- **`K360S` v1 专用无 LZW / 局部差分流格式（Phase 8 · 真 60 FPS / 16-bit 真彩）**：
  - 零额外代码钩子自动识别 `"K360"` 魔数，完全向后兼容 GIF / BMP；
  - 支持 4 种零 LZW 编解码器：`RAW_RGB565`、`PAL8`、`RLE_RGB565`（16-bit 真彩 PackBits-16）、`RLE_PAL8`（256 色 PackBits-8）；
  - 支持 **多脏区局部差分（Dirty-Rect Delta）**、**`1 ms` 无漂移帧率节拍**（轻松稳跑 **60.00 FPS** `[16, 17, 17] ms`）、以及 `64 MHz / 48 MHz` 16-bit PDMA 可选标志。
- **工业级防变砖安全核（Safety Core）**：
  - **4/4 冻结安全区 0 字节修改**（`SystemInit`、`SYS_Init`、`UART_Cmd_And_LDROM_ISP`、`CPU_Reset_Helper` 静态审计 SHA-256 严格一致）；
  - 硬件看门狗 **WDT (26.2s)** + **HardFault 异常接管**（立即停止 PDMA、恢复原厂 48 MHz PCLK1 8-bit SPI2、记录故障邮箱并软复位自动进入 **Safe Mode**）；
  - **3× 启动失败自动 Safe Mode** + **SPIM `CDINVAL` 缓存一致性修复** + 任何状态下均可由 LCFAN 桥接 **LDROM ISP** 救砖刷回原厂。
- **开箱即用单文件一体化工具 `MSI_K360_Studio.exe`**：
  - 内置「媒体传屏（K360S / GIF / 视频裁剪预览直传）」+「固件刷写与恢复（内置 Phase 5–8 与原厂 v0005 回退 + 自定义 `.bin` 向量表防误刷校验）」。

---

## Verified Benchmarks / 硬件级模拟实测数据

以下数据均来自本项目 Cortex-M4 Unicorn 硬件级模拟器（`192 MHz` + 真实 SPI2 8-Level FIFO + 动态 `48/64 MHz` 时钟 + `SUSPITV` 建模，完整报告见 [`build/p7_test_report.json`](build/p7_test_report.json) 与 [`build/p8_test_report.json`](build/p8_test_report.json)）：

| 固件 / 模式 | 测试场景 (`240×320`) | 单帧耗时 | 理论最高 FPS | SPI2 流量 | 像素误差 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **原厂 v0005 (`0xFBC9`)** | 256 色全屏抖动 GIF | `120.78 ms` | `8.28 fps` | `581,524 B` | 0 |
| **Phase 6 (`0x8660`)** | 64 色全屏不透明 GIF (48 MHz PDMA) | `25.96 ms` | `38.52 fps` | `153,614 B` | 0 |
| **Phase 7 (`0x9631`)** | 64 色全屏不透明 GIF (64 MHz 16-bit PDMA) | `19.55–20.35 ms` | `49.1–51.1 fps` | `153,614 B` | 0 |
| **Phase 8 (`0x9824`)** | `K360S` 全屏 100% (`RAW_RGB565` / `RLE_PAL8`) | `20.01–20.02 ms` | `50.0 fps` | `153,614 B` | 0 |
| **Phase 8 (`0x9824`)** | `K360S` 50% 局部差分 (`RLE_PAL8`) | **`10.02 ms`** | **`99.8 fps`** | `76,814 B` | 0 |
| **Phase 8 (`0x9824`)** | `K360S` 25% 局部差分 (`RLE_PAL8`) | **`5.02 ms`** | **`199.2 fps`** | `38,414 B` | 0 |
| **Phase 8 (`0x9824`)** | `TMR1` 500× 1 ms 中断测试（对比原厂 1000 次 ISR） | **500 次 ISR (0 尾链)** | **精确 1.00× 原速** | — | — |

---

## Quick Start / 快速上手

### 方式 1：直接下载一体化桌面工具（推荐）
1. 前往本仓库 [**Releases**](https://github.com/baozi977/msi-k360-lcd-turbo/releases) 下载 **`MSI_K360_Studio.exe`**（独立单文件，免安装 Python）。
2. 双击运行，点击右上角 **「管理员重启」** 获取管理员权限（用于安全停止/恢复 `MSI_Center_Service`）。
3. 切到 **「固件刷写与恢复」** 页签，选择 **Phase 8 旗舰版（`CKS=0x9824`）** 并点击刷写（全程约 45–60 秒，含自动校验与 35 秒实机看门狗存活烤机；随时可一键选「原厂官方固件回退」恢复出厂）。
4. 切回 **「媒体传屏」** 页签，直接拖入 GIF / PNG / JPG / WebP / MP4 或 `.k360s` 文件，实时预览并一键写入 K360 屏幕！

### 方式 2：从源码自行编译与验证
> 本 Git 源码树**不包含**微星专有原厂固件（`stock/`）与官方刷写器 DLL（`flasher/`）。如需自行复现编译，请从本机 MSI Center 更新目录提取 `MS_B130_LCLCD_v0005_20210617_woCKS.bin`（`SHA-256: eee6650d77f27488cdade01d162dfcb5d78e76505ff15bea7a3feb637d6ff9de`）放入 `stock/`，并将官方 `MSI_B310_UpdateTool.exe`、`MsiHid.dll` 与 `SDK/` 放入 `flasher/`。

```bash
# 1. 编译 Phase 8 固件（需 arm-none-eabi-gcc + Python capstone）
python3 tools/build_p8.py

# 2. 运行 Phase 8 全量 9 项 + Phase 2 安全核 7 项 Unicorn 硬件仿真测试
python3 sim/test_p8_k360s_turbo.py
python3 sim/test_p2_safety.py

# 3. 在 Windows 上打包单文件 MSI_K360_Studio.exe（需 Python 3.11 + Pillow + NumPy + PyInstaller）
python tools/build_exe.py
```

---

## Repository Structure / 目录结构

```text
├── phase0_manifest.json          # K360 M481 / LCFAN 硬件地址与原厂校验清单
├── tools/
│   ├── patch_framework.py        # ARM Thumb-2 声明式补丁编译器与静态安全审计器
│   ├── build_p2.py .. build_p8.py# Phase 2 ~ Phase 8 固件构建脚本（纯 C + 汇编源码内联）
│   ├── k360s_codec.py            # K360S v1 无 LZW 局部差分编解码器与校验器
│   ├── k360_upload_gif.py        # 零第三方依赖 Windows 原生 HID + WinUSB 10 MB 上传引擎
│   ├── k360_uploader_gui.py      # MSI K360 LCD Studio 图形化传屏 + 刷机一体化后端与前端
│   ├── k360_flash_p2.ps1         # 32 位官方 ISP 刷写包装脚本（含 SHA-256/Sum16 校验与 35s WDT 烤机）
│   ├── encode_k360_video.py      # 命令行高画质视频转 K360（自适应 128-256c 不透明子框 GIF / 60fps K360S）
│   └── build_exe.py              # PyInstaller 单文件 .exe 构建脚本
├── sim/
│   ├── k360_emu.py               # Cortex-M4 Unicorn 硬件仿真器（SPI2 FIFO/PDMA/动态时钟/TMR1 跨时钟域/WDT/SPIM）
│   └── test_p2_*.py .. test_p8_*.py # 各阶段自动化像素级与安全核测试套件
└── build/
    ├── k360_p*_meta.json         # 各阶段符号表、补丁位点与静态审计元数据
    └── p*_test_report.json       # Unicorn 完整测试报告
```

---

## Disclaimer / 免责声明

本项目为非官方社区逆向与固件优化研究，与微星（MSI）或新唐（Nuvoton）无任何关联。尽管本项目经过严格的静态安全区冻结审计、Unicorn 硬件级故障注入测试与实机 35 秒看门狗烤机验证，刷写第三方固件仍存在一定风险，请自行承担使用风险并确保刷写期间供电与 USB 连接稳定。本项目 Git 源码采用 [MIT License](LICENSE) 开源。
