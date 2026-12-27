# x100-filmsim

English | [中文](README.zh-CN.md)

Custom film simulations for the original Fujifilm X100 (firmware 2.11), loaded from an SD card into RAM without modifying internal firmware.

No Fujifilm firmware files are included in this repo. Bring your own official 2.11 `FPUPDATE.DAT` to build the card files locally.

## Film simulations

Replaces the four monochrome slots (`PROVIA`, `Velvia`, `ASTIA`, and `SEPIA` stay unchanged):

- `B` → ACROS (black & white)
- `B_Y` → ETERNA/CINEMA (color)
- `B_R` → CLASSIC NEG (color)
- `B_G` → CLASSIC CHROME (color)

## Usage

1. Format an SDHC card (32 GB or smaller) as FAT32.
2. Build the card files locally from your official X100 2.11 `FPUPDATE.DAT` using the scripts in this repo and the SD-card boot recipe from [openfugaku/openfugaku-tools PR #1422](https://github.com/openfugaku/openfugaku-tools/pull/1422). Copy the three `.bin` files to the root of the SD card.
3. With the camera off, hold `Fn` and press the command lever inward while flipping power to `ON` for 2–3 seconds, then wait about a minute for it to finish loading.
4. Power off and turn it back on normally (or remove the card) to return to stock firmware 2.11.

## Credits

Built on [openfugaku/openfugaku-tools](https://github.com/openfugaku/openfugaku-tools) and flipactual's X100 SD-card boot recipe (PR #1422).
