# x100-filmsim

[English](README.md) | 中文

给一代 Fujifilm X100（固件 2.11）加的 4 款胶片模拟，从 SD 卡加载到内存运行，不会改动机身自带固件。

仓库里不放任何原厂固件文件，需要自己准备官方 2.11 的 `FPUPDATE.DAT` 在本地生成。

## 新增胶片模拟

原地替换原厂 4 个黑白槽位，`PROVIA`、`Velvia`、`ASTIA` 和 `SEPIA` 保持不变：

- `B` → 黑胶 / ACROS（黑白）
- `B_Y` → 电影胶片 / ETERNA/CINEMA（彩色）
- `B_R` → 经典负片 / CLASSIC NEG（彩色）
- `B_G` → 经典正片 / クラシッククローム（彩色）

## 怎么用

1. 准备一张 32 GB 以内的 SDHC 卡，格式化成 FAT32。
2. 配合 [openfugaku/openfugaku-tools PR #1422](https://github.com/openfugaku/openfugaku-tools/pull/1422) 和本仓库里的脚本，用你自己的官方 2.11 固件生成启动文件，把生成的三个 `.bin` 放到 SD 卡根目录。
3. 相机在关机状态下，按住 `Fn` 并往里按住命令拨杆，同时把开关拨到 `ON`，保持两三秒后松手，黑屏等大约一分钟就会进入界面。
4. 想用回原厂时，直接关机再正常开机（或者拔掉 SD 卡）就行。

更细的制卡步骤见 [SD_BOOT_GUIDE.md](SD_BOOT_GUIDE.md)。

## 致谢

基于 [openfugaku/openfugaku-tools](https://github.com/openfugaku/openfugaku-tools) 以及 flipactual 的 X100 SD 卡启动方案（PR #1422）。
