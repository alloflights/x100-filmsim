# x100-filmsim

Custom film simulations for the original **Fujifilm X100 (firmware 2.11)**, built as a safe RAM-only SD-card boot mod on top of [openfugaku/openfugaku-tools PR #1422](https://github.com/openfugaku/openfugaku-tools/pull/1422).

**No Fujifilm firmware files are included.** You supply your own official `FPUPDATE.DAT` (v2.11) locally to build the SD card files.

## Film Simulations (replaces the 4 monochrome slots)

| Slot | Original | New Name (EN / ZH-CN / JA) | Output |
| :--- | :--- | :--- | :--- |
| `B` (6) | MONOCHROME | `ACROS` / `黑胶` / `ACROS` | Monochrome |
| `B_Y` (8) | MONO+Ye | `ETERNA/CINEMA` / `电影胶片` / `ETERNA/CINEMA` | Color |
| `B_R` (7) | MONO+R | `CLASSIC NEG` / `经典负片` / `CLASSIC NEG` | Color |
| `B_G` (9) | MONO+G | `CLASSIC CHROME` / `经典正片` / `クラシッククローム` | Color |

`PROVIA`, `Velvia`, `ASTIA`, and `SEPIA` remain stock and untouched.

## What's Inside

- `build_x100_4filmsim_v2.py` — trilingual (EN / ZH-CN / JA) UI string patcher
- `build_x100_4filmsim_isp_hook_v23.py` — Still JPEG ISP hook (uses static `0x00ffe478` gate, preserves live WB `0xfff30304`, covers `0x00a4aeb8` & `0x009edb20`)
- `build_x100_4filmsim_liveview_hook_v23.py` — Live View ISP hook (uses static `0x00ffe478` gate, unlocks color chroma on slots 7/8/9, covers `0x00a4ada0`, `0x00a4ae18`, & `0x009edb2c`)
- `build_x100_4filmsim_full_v4.py` — combines UI strings + Still + Live View hooks into a patched update image
- `build_x100_sd_filmsim.py` — patches both the executable RAM region and appended Flash mirror of PR #1422's `ffuser.bin` (supports `--verify`)
- `verify_x100_filmsim_isp.py`, `test_x100_isp_hook_v2.py`, `test_x100_liveview_hook_v2.py` — offline verification & regression tests
- `SD_BOOT_GUIDE.md` — detailed step-by-step SD card preparation guide (Chinese)

## Quick Start (SD-card RAM boot)

1. Prepare a **≤ 32 GB SDHC** card formatted as **FAT32** (SDXC/exFAT is not supported by the 2011 Boot ROM).
2. Generate the base SD card files from your official X100 2.11 `FPUPDATE.DAT` using `fujimod-sd-card` and PR #1422's `x100_card.py`.
3. Run `python3 build_x100_sd_filmsim.py` to produce `ffuser.bin` (alongside the untouched `ffsys.bin` and `ffboot.bin`), and copy all three `.bin` files to the root of the SD card.
4. With the camera off and battery charged, hold **`Fn` + press the command lever inward** while flipping power to **`ON`** for 2–3 seconds, then wait ~1 minute (black screen) for the card to load into RAM.
5. **Rollback**: turn the camera off and power on normally (without the combo, or remove the card) to return straight to stock firmware 2.11.

## Credits

- [openfugaku/openfugaku-tools](https://github.com/openfugaku/openfugaku-tools) (formerly `fujimod`)
- Contributor **flipactual** for the X100 2.11 SD-card boot recipe (PR #1422)

---

# 中文简介

一代 **Fujifilm X100（固件 2.11）** 4 款新胶片模拟补丁脚本（**纯 RAM SD 卡启动，不刷写机身 NAND**），基于 `openfugaku/openfugaku-tools` PR #1422。本仓库**不包含任何原厂固件文件**，需自备官方 2.11 `FPUPDATE.DAT` 在本地生成。

原地替换原厂 4 个黑白槽位（`PROVIA` / `Velvia` / `ASTIA` / `SEPIA` 保持原厂不动）：`B` → **ACROS / 黑胶**（黑白），`B_Y` → **ETERNA/CINEMA / 电影胶片**（彩色），`B_R` → **CLASSIC NEG / 经典负片**（彩色），`B_G` → **クラシッククローム / 经典正片**（彩色）。

详细制卡与回滚步骤见 [SD_BOOT_GUIDE.md](SD_BOOT_GUIDE.md)。
