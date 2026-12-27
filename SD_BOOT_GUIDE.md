# Fujifilm FinePix X100（Ver. 2.11）纯 RAM SD 卡启动操作手册

> **机制与风险说明**：基于 FujiMod PR #1422 的 SD 卡引导方案在相机 RAM 中加载 `ffuser.bin` 并仅重定向了 **Flash 读取路径**（`flash_read`），**不会主动执行机身 NAND 固件刷写**；但请注意：
> 1. 引导期间会在高地址内存 **`0x4affc000..0x4d04bfff`** 建立约 33.8 MB 的 Flash 镜像与校验表，在极端内存占用场景（如长连拍/重度缓存）下存在理论占用风险；
> 2. 带 4 款自定义胶片模拟 Hook 的 `card_4filmsim` 版本目前已完成离线逐字节校验与模拟器回归验证，**尚待真机实拍验证**；
> 3. **强烈建议严格按照下方“两步安全验证法”操作**：先用未改胶片模拟的 `card_stock` 验证真机引导链路，再切换 `card_4filmsim`。

---

## 1. 硬件与存储卡要求

- **机身固件版本**：Fujifilm FinePix X100 **Ver. 2.11**（已核对与原厂 `FPUPDATE.DAT` 匹配）。
- **SD 卡规格**：**SDHC 容量 ≤ 32 GB**，格式化为 **FAT32**（2011 年 X100 引导 ROM 不支持 SDXC / exFAT）。
- **电量建议**：使用满电电池，避免加载过程中断电。

---

## 2. 推荐两步安全验证法

### 第一步：原厂对照卡验证（`card_stock` 或 `card_stock_marker`）
先使用未改动胶片模拟的 `card_stock`（或仅将英文菜单标题改为 `"FUJIMOD  MENU"` 的 `card_stock_marker`）验证 SD 卡兼容性、按键组合手法与真机纯 RAM 启动流程可以正常跑通。

### 第二步：切换 4 款新胶片模拟卡（`card_4filmsim`）
第一步确认真机可稳定进入 UI 后，再将 SD 卡根目录的 3 个文件替换为 `card_4filmsim` 目录内容，开机进入胶片模拟菜单测试替换后的 4 个黑白槽位（`card_4filmsim` 已同步打补丁至前段可执行 RAM 镜像区与后段附加 Flash 镜像区）：
- 槽位 6：`ACROS`（黑白）
- 槽位 7：`CLASSIC NEG.`（彩色）
- 槽位 8：`ETERNA`（彩色）
- 槽位 9：`CLASSIC CHROME`（彩色）

*(原厂 PROVIA / Velvia / ASTIA / SEPIA 走透传路径，未改动其参数；真机实拍色彩与稳定性待上机实测确认。)*

---

## 3. SD 卡根目录文件清单

将所选卡片目录（`card_stock` 或 `card_4filmsim`）中的以下 **3 个文件** 直接复制到 FAT32 SD 卡**根目录**：

| 文件名 | 作用说明 | 大小 |
| :--- | :--- | :--- |
| `ffsys.bin` | PR #1422 系统引导配置（原样保留不改） | `512` 字节 |
| `ffboot.bin` | PR #1422 纯 RAM 引导加载器（原样保留不改） | `1,056` 字节 |
| `ffuser.bin` | 含 `PRESTART`、`FLASH_READ`、前段可执行 RAM 镜像及后段 49 MB 附加 Flash 镜像 | `49,404,776` 字节（`0x2f1db68`） |

> **注意**：**不要**把 `FPUPDATE.DAT` 或 `x100_211_4filmsim_full_v3.DAT` 拷进 SD 卡根目录。

---

## 4. 真机开机步骤与预期现象

1. 相机处于关机状态，插入已拷好 3 个文件的 SDHC FAT32 存储卡。
2. **开机组合键**：同时**按住机身 `Fn` 键 + 按下命令拨杆（command-lever press）**，保持按住的同时将电源开关拨到 **ON**。
3. **预期现象**：
   - 屏幕会保持**黑屏约 1 分钟**（此时 `ffboot.bin` 正在将约 49 MB 的 `ffuser.bin` 加载进 RAM 并构建高地址 Flash 镜像与校验表），请耐心等待、切勿强行拔电池；
   - 加载完成后进入拍摄 UI，可在胶片模拟菜单中逐项切换并实拍验证 Live View 与直出 JPEG 效果。

---

## 5. 回滚原厂固件

- **关闭电源开关**，松开所有按键，**正常开机（不按任何组合键）**，即可恢复从机身内部原厂 2.11 固件正常启动。
- 如不再使用，取出 SD 卡或删除卡根目录下的 `ffsys.bin`、`ffboot.bin`、`ffuser.bin` 即可。

---

## 6. 制作与校验命令

在工作目录 `/Volumes/cqy/x100逆向` 下运行（所有校验均使用显式条件判断，即使在 `python3 -O` 下亦不会被跳过）：

```bash
# 1. 离线 dry-run 双区映射与边界安全审计（不写盘）
python3 -O x100_work/build_x100_sd_filmsim.py --dry-run

# 2. 基于 card_stock 生成双区同步的 card_4filmsim
python3 -O x100_work/build_x100_sd_filmsim.py \
  --base-card x100_work/sd_out/card_stock \
  --out-card  x100_work/sd_out/card_4filmsim

# 3. 逐字节校验生成的 card_4filmsim（同时校验 RAM 区 1,441 B 与 Flash 区 2,136 B）
python3 -O x100_work/build_x100_sd_filmsim.py --verify \
  --base-card x100_work/sd_out/card_stock \
  --out-card  x100_work/sd_out/card_4filmsim
```

---

## 7. 文件 SHA-256 校验核对表

拷卡前请使用 `shasum -a 256 /Volumes/<SD卡>/ff*.bin` 核对以下校验和：

| 卡片版本 | 文件名 | 预期 SHA-256 | 说明 |
| :--- | :--- | :--- | :--- |
| 通用（两卡一致） | `ffsys.bin` | `0a38109bc0e7439049c8c565daf472f413d569d00b108ddc1a0edc9bbbe4f0d9` | PR #1422 原样保留，已离线校验 |
| 通用（两卡一致） | `ffboot.bin` | `9ddef5424a9fd8619ebba079e9cced6b7ccc91ed8372a2b04d54430eec2406ae` | PR #1422 原样保留，已离线校验 |
| `card_stock` | `ffuser.bin` | `e58133d6c32bb22a56386181ea6ffd7c50a0893ff5fad83b2c06d301eb72c57d` | PR #1422 原厂对照卡 |
| `card_stock_marker` | `ffuser.bin` | `119272e1544282e34c239633cf4e438ed84845bf3780d0bbf06a9649a4ebbbf2` | PR #1422 标题标记对照卡 |
| `card_4filmsim` | `ffuser.bin` | `d70f8fd168d02dbc42b6149bbd0b7f3d0a3c8021a7580a83a43e435b8af24b67` | v2.2 双区同步（RAM 1,441 B + Flash 2,136 B = 3,577 B），已离线校验、待真机实拍验证 |
