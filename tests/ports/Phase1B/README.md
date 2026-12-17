# Cider Framework · Phase 1B end-to-end test

SPDX-License-Identifier: GPL-3.0-or-later

`phase1b_e2e` (CTest) 验证 `cider --root <rootfs>` 全链路：B2 加载（thin/FAT 动态
Mach-O、`LC_MAIN` + `LC_LOAD_DYLINKER`）+ B3（Commpage 与同源 sysctl）+ B4（线程生命
周期 / `%gs` TSD）+ B5（`DarwinBridge` rootfs 文件、syscall、machdep）+ A1–A6。

## 文件

| 文件 | 说明 |
|---|---|
| `guest.S` | 真实 x86_64 客体汇编：读 `0x7FFFFFE00000` Commpage signature；`sysctl({6,1})` 读 `hw.machine`；`machdep 0x3000003` 设置并经 `%gs:0` 读回 TSD marker；`open/read/fstat64/close("/payload.txt")` 并校验 `st_size`；`write(1, ...)` 输出结果后 `exit(0)`。 |
| `make_guest.py` | 用宿主 GNU `as --64` 汇编 `guest.S` 并封装为动态 x86_64 Mach-O（`__PAGEZERO`/`__TEXT`/`__DATA` + `LC_MAIN`/`LC_LOAD_DYLINKER`/`LC_LOAD_DYLIB`），同时生成含 arm64 诱饵切片的 FAT universal 与 arm64-only FAT 负例。 |
| `phase1b_e2e.py` | 创建临时 rootfs（`payload.txt` = `cider-phase1b-rootfs`），驱动 `cider --root`：thin 与 FAT 动态镜像、`--root=` 形式、`--load-only`、arm64-only FAT 拒绝、无 `--root` 静态模式拒绝动态镜像、`--help` 展示 `--root`；精确校验 `stdout`、退出码与 `stderr` 三行官方欢迎语严格分离。 |
| `CMakeLists.txt` | 注册 CTest `phase1b_e2e`（经 `tests/ports/CMakeLists.txt` 挂载）。 |

## 预期 stdout（精确字节）

```
cp:commpage 64-bit
sysctl:x86_64
tsd:OK
file:cider-phase1b-rootfs
```
