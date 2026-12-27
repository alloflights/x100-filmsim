# x100-filmsim

Custom film simulations for the original **Fujifilm X100 (firmware 2.11)**, booted from an SD card in RAM without flashing the camera.

No Fujifilm firmware files are included. You supply your own official 2.11 update file locally to generate the SD card files.

## Film Simulations

Replaces the four monochrome slots (`PROVIA`, `Velvia`, `ASTIA`, and `SEPIA` stay unchanged):

- `B` → **ACROS / 黑胶** (black & white)
- `B_Y` → **ETERNA/CINEMA / 电影胶片** (color)
- `B_R` → **CLASSIC NEG / 经典负片** (color)
- `B_G` → **クラシッククローム / 经典正片** (color)

## Usage

1. Prepare a **≤ 32 GB SDHC** card formatted as **FAT32**.
2. Use the included scripts with your official X100 2.11 `FPUPDATE.DAT` and the SD-card boot recipe from [openfugaku/openfugaku-tools PR #1422](https://github.com/openfugaku/openfugaku-tools/pull/1422) to generate the card files, then copy the three `.bin` files to the root of the SD card.
3. With the camera off, hold **`Fn` + press the command lever inward** while turning power **`ON`** for 2–3 seconds, then wait about 1 minute for it to boot.
4. **Rollback**: turn the camera off and power on normally (or remove the SD card) to return to stock firmware 2.11.

Detailed Chinese instructions: [SD_BOOT_GUIDE.md](SD_BOOT_GUIDE.md).

## Credits

Built on [openfugaku/openfugaku-tools](https://github.com/openfugaku/openfugaku-tools) and the X100 SD-card boot recipe by **flipactual** (PR #1422).

---

# 中文说明

一代 **Fujifilm X100（固件 2.11）** 4 款新胶片模拟，**纯内存 SD 卡启动，不刷写机身，关机正常开机即回原厂**。本仓库不包含任何原厂固件，需要自备官方 2.11 固件在本地生成。

原地替换原厂 4 个黑白槽位（`PROVIA / Velvia / ASTIA / SEPIA` 保持原厂不动）：`B` → **ACROS / 黑胶**（黑白），`B_Y` → **ETERNA/CINEMA / 电影胶片**（彩色），`B_R` → **CLASSIC NEG / 经典负片**（彩色），`B_G` → **クラシッククローム / 经典正片**（彩色）。

详细制卡、开机和回滚步骤见 [SD_BOOT_GUIDE.md](SD_BOOT_GUIDE.md)。
