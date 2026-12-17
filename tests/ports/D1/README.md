# Cider Framework · D1 (`entry-dyld`)

SPDX-License-Identifier: GPL-3.0-or-later

D1 入口与集成：定义只读 `LaunchFacts` 与 `DarwinBridge` 扩展分发挂点，实现
`cider --root <dir> --dyld [--load-only] -- <guest-path> [args...]`，解析磁盘
`MH_DYLINKER`（`/usr/lib/dyld`、`LC_UNIXTHREAD` x86_64 入口、`LC_ID_DYLINKER` 身份），
按公开 XNU `load_dylinker` ABI 构造带 `main_mh` 前缀的 16B 对齐 `KernelArgs` 栈并以
独立解释器入口启动，信号路径使用预分配定长、无分配无锁诊断环形缓冲（退出后输出）。

## 文件

| 文件 | 说明 |
|---|---|
| `dyld_guest.S` | 自制合成 `MH_DYLINKER` 客体：校验 `[rsp]=main_mh`、`argc=3`、`argv`、空 `envp` 及 10 项 `apple[]`，成功输出 `D1-DYLINKER-MARKER main_mh=0x100000000 argc=3\n` 并退出 42；失败输出 `D1-CHECK-FAIL\n` 并退出 43。 |
| `main_bad.S` | 主程序 `MH_EXECUTE` 的 `LC_MAIN` 负例代码：若被误当入口会输出 `D1-MAIN-ENTRY-SHOULD-NOT-RUN\n` 并退出 77。 |
| `make_d1_fixtures.py` | 用 GNU `as --64` 汇编并生成 `dyld_thin.macho`（vmaddr 0、`LC_UNIXTHREAD` entry 0x400、`LC_ID_DYLINKER=/usr/lib/dyld`）、`dyld_bad_id.macho`、`main_bad.macho` 与含 arm64 诱饵切片的 `main_bad_fat.macho`。 |
| `d1_unit_test.cpp` | 单元测试：`parse_dyld_linker`/`apply_dyld_slide`/`place_dyld_linker`/`make_dyld_image_plan`、`parse_dynamic_macho`、`build_kernel_args_stack` 逐字段校验 `main_mh/argc/argv/envp/apple[]` 与对齐/red zone/负例、`LaunchFacts::classify`、`DarwinBridge` 扩展分发 hook 与 `main_thread_port`。 |
| `d1_e2e.py` | 端到端 10 用例：`--load-only` 预检诊断、thin/FAT 主程序 `--dyld` 运行（exit 42 + marker + trace `img=dyld+` + 主入口未执行）、缺失解释器 / `LC_ID_DYLINKER` 不匹配 / 非 `MH_DYLINKER` 拒绝、`--dyld` CLI 参数错误 exit 2、`--help`。 |
| `CMakeLists.txt` | 双模式：独立 `cmake -S tests/ports/D1 -B build/dyld-D1` 或由 `tests/ports/CMakeLists.txt` 挂载。 |

## 独立构建运行

```sh
cmake -S tests/ports/D1 -B build/dyld-D1
cmake --build build/dyld-D1 -j
ctest --test-dir build/dyld-D1 --output-on-failure
```

## 真机只读预检（材料就绪时）

```sh
build/dyld-D1/runner/cider --root /home/cuteaplane/.gemini/antigravity/scratch/macos-rootfs \
  --dyld --load-only -- /usr/bin/uname -m
```
