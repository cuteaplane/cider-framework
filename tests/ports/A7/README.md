# Cider Framework · A7 (`fixture`)

SPDX-License-Identifier: GPL-3.0-or-later

Phase 1A 独立夹具：生成无动态依赖的 x86_64 静态 Mach-O 样例（含正向、错误返回、
六寄存器参数与非法镜像负例），自带结构自检，并提供可复用的 `cider` 运行器验收脚本。

- 不依赖 macOS SDK 或任何 Apple 专有工具；仅使用 Python 3 标准库与可选的宿主 GNU
  `as --64`（不可用时自动回退到纯 Python 字节码编码）。
- 仅写入本目录与输出目录（默认 `build/a7/`）。

## 文件

| 文件 | 说明 |
|---|---|
| `hello.S` | 主正向样例的 GAS x86_64 汇编：`write(1, "Hello, Cider\n", 13)` -> `exit(0)`。编写为位置无关的本地 RIP 相对寻址，GNU `as` 不产生重定位。 |
| `make_macho.py` | 纯 Python 生成器与结构自检。默认用宿主 `as --64` 汇编 `hello.S` 并提取 `.text`（纯 Python ELF64 解析），封装为静态 Mach-O 64；纯 Python 字节码构建其余扩展/负例；对写入磁盘后的每个产物重新读取并校验。 |
| `expect.py` | 可复用运行器验收脚本：精确比对 stdout 字节、校验退出码、每次启动超时控制、重复启动/100 次循环模式、负例拒绝检查。缺夹具时可自动调用 `make_macho.py` 生成。 |
| `README.md` | 本说明。 |

## 快速开始

```sh
# 1. 生成全部夹具到 build/a7/ 并执行结构自检（退出码 0 表示通过）
python3 tests/ports/A7/make_macho.py

# 等价指定输出目录 / 强制纯 Python 后端 / 仅校验已有产物
python3 tests/ports/A7/make_macho.py --out-dir build/a7
python3 tests/ports/A7/make_macho.py --out-dir build/a7 --backend python
python3 tests/ports/A7/make_macho.py --check-only --out-dir build/a7

# 2. 验收 cider runner（默认 case=hello，精确要求 stdout == b"Hello, Cider\n"，退出码 0）
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider

# 100 次重复启动验收模式
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --loop-100

# 其他预置样例（可覆盖期望）
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case errno_ret
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case unknown_syscall
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case six_regs
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case negative
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case all

# runner 命令行形态不同时使用模板（{macho} 会被替换为夹具路径）
python3 tests/ports/A7/expect.py --runner-cmd "build/ports/runner/cider {macho}" --loop-100

# 超时与期望覆盖示例
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --timeout 2.5
python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case unknown_syscall --expect-exit nonzero
```

`expect.py` 在默认 `build/a7/` 缺少夹具文件时会自动调用 `make_macho.py` 补齐（加
`--no-generate` 可禁用）。`--runner` 的默认调用形式为 `RUNNER <macho>`；如需子命令或
参数，请使用 `--runner-cmd`。

## 生成产物与预期行为

默认输出目录 `build/a7/`。所有正例均为固定的 `__TEXT` 地址 `0x100000000` 与 4 KiB 页对齐。

| 产物 | 类型 | 预期 stdout（精确字节） | 预期退出码 | 说明 |
|---|---|---|---|---|
| `hello_cider.macho` | 正向 | `Hello, Cider\n` | `0` | `write(1, msg, 13)`（`rax=0x2000004`）后 `exit(0)`（`rax=0x2000001`）。 |
| `errno_ret.macho` | 运行时错误返回 | 空 | `9` | `write(-1, msg, 13)` 触发 BSD CF 错误约定（`CF=1`，`rax=EBADF=9`），随后按返回值 `exit(rax)`。若编码器未设置 CF（误判成功），走标记分支退出 `125`，且可能污染 stdout。 |
| `unknown_syscall.macho` | 未知调用 | 空 | `78` | 调用未分配的 BSD 类系统调用 `0x2000fff`，期望 `CF=1`、`rax=ENOSYS=78`，随后 `exit(rax)`；`CF=0` 时退出 `125`。 |
| `six_regs.macho` | 六寄存器参数校验 | `6regs ok\n` | `0` | 调用 6 参数 Darwin BSD `mmap`（`rax=0x20000c5`）：`rdi=0`（addr）、`rsi=4096`（len）、`rdx=3`（PROT_READ\|PROT_WRITE）、`r10=0x1002`（MAP_PRIVATE\|MAP_ANON，Darwin）、`r8=-1`（fd）、`r9=0`（offset）。成功后向映射页写入 `6regs ok\n` 并以 `write(1, mapped, 9)` 输出、`exit(0)`；若 `CF=1`，退出 `rax & 0xff`（例如仅实现 `write/exit` 的最小桥接返回 `ENOSYS=78`）。 |
| `process_start.macho` | 进程启动栈 ABI | `argc=1\nargv0=<夹具路径>\n` | `0` | 严格以 Darwin `_start` 约定进入（`rsp == initial_rsp`、`[rsp] == argc`、`[rsp+8] == argv[0]`）：读取 `[rsp]` 的 `argc` 与 `[rsp+8]` 的 `argv[0]` 字符串，经 BSD `write(1, ...)` 输出 `argc=1\nargv0=<argv0>\n` 后 `exit(0)`。`expect.py` 按传入夹具路径动态推导期望 stdout。 |
| `truncated.macho` | 非法镜像 | 空 | 非零 | `hello_cider.macho` 截断至 64 字节（header 声明的 `sizeofcmds` 超出文件），应被拒绝为 `truncated`。 |
| `arm64.macho` | 非法镜像 | 空 | 非零 | 结构合法的 arm64 Mach-O（`CPU_TYPE_ARM64=0x0100000c`、`ARM_THREAD_STATE64` flavor 6/count 68），应被拒绝为 `unsupported_arch`/`unsupported_slice`。 |
| `dylinker.macho` | 非法镜像 | 空 | 非零 | 在有效 x86_64 静态镜像上附加 `LC_LOAD_DYLINKER`（`/usr/lib/dyld`），应被拒绝为 `unsupported_interpreter`。 |
| `non_exec_entry.macho` | 非法镜像 | 空 | 非零 | `__TEXT` 的 `initprot/maxprot=VM_PROT_READ`（无可执行权限），入口 rip 指向其中，应被拒绝为 `non_executable_entry`。 |
| `bounds_violation.macho` | 非法镜像 | 空 | 非零 | `__TEXT` 声明 `filesize=0x1000` 超过实际文件长度，应被拒绝为 `bounds_violation`。 |

> 说明：`process_start.macho` 验证真实 Darwin 进程启动栈 ABI（入口 `%rsp == initial_rsp`，
> `[%rsp] == argc`、`[%rsp+8] == argv[0]`），对应的纯汇编源码在 `process_start.S`；`make_macho.py`
> 同时支持 `--backend as` 与 `--backend python` 且两者产物逐字节一致。
> `six_regs.macho` 依赖 6 参数 BSD `mmap(197)` 适配，已由 `ports/bridge/minimal/` 提供最小匿名映射实现。
> `errno_ret.macho` 要求 `write` 对非法 fd `-1` 按 Darwin ABI 返回 `EBADF=9` 且置 `CF=1`；
> 若最小桥接错误地把任意 fd 当作成功写入，该样例会以退出码 `125` 与污染 stdout 明确失败。

## Mach-O 结构约定

- 文件头：`mach_header_64`，`magic=MH_MAGIC_64 (0xfeedfacf)`，`cputype=CPU_TYPE_X86_64
  (0x01000007)`，`cpusubtype=3`，`filetype=MH_EXECUTE (2)`，`flags=MH_NOUNDEFS (0x1)`。
- 加载命令（无任何动态依赖命令，无 `LC_LOAD_DYLINKER`/`LC_LOAD_DYLIB`/`LC_DYLD_INFO` 等）：
  1. `LC_SEGMENT_64` `__PAGEZERO`：`vmaddr=0`，`vmsize=0x100000000`（4 GiB），
     `fileoff=0`，`filesize=0`，`maxprot=initprot=0`，`nsects=0`。
  2. `LC_SEGMENT_64` `__TEXT`：`vmaddr=0x100000000`，`vmsize=0x1000`（4 KiB 对齐），
     `fileoff=0`，`filesize=实际文件长度`（余下到页尾为零填充），`maxprot=initprot=R|X (5)`。
     - `__text`：紧跟在加载命令之后（16 字节对齐），`flags=0x80000400`（纯指令/含指令）。
     - `__const`：紧接 `__text` 之后存放字符串常量（如 `"Hello, Cider\n"`，13 字节）。
  3. `LC_UNIXTHREAD`：`x86_THREAD_STATE64`（`flavor=4`，`count=42`，168 字节状态）。
     `rip` 指向 `__TEXT,__text` 起始地址；`rsp=0`（客户栈由 `ImagePlan::stack` /
     `EnterRequest::stack_pointer` 提供）；`rflags=0x202`，`cs=0x2b`。
- `make_macho.py` 自检项：
  - `MH_MAGIC_64`、`CPU_TYPE_X86_64`、`MH_EXECUTE`；
  - 加载命令边界与总数、仅允许静态命令（`LC_SEGMENT_64`、`LC_UNIXTHREAD`）；
  - 段 `vmaddr`/`vmsize`/`fileoff` 4 KiB 页对齐、段/节边界不越界、虚拟区间不重叠、无 64 位溢出；
  - 入口 `rip` 落在可执行 `__TEXT` 的指令节（`__text`）内且位于节起始；
  - 正例代码节包含预期 `mov rax, imm32` 系统调用号与 `syscall` 指令编码，`__const`
    内容及 `lea rsi, [rip+disp32]` 目标地址正确；
  - 负例分别按预期被判定为 `truncated`、`unsupported_arch`、`unsupported_interpreter`、
    `non_executable_entry`、`bounds_violation`。

## 未覆盖项 / 边界

- 本目录只生成夹具并做结构自检，不实现或运行 `cider` runner；实际客户代码执行通过
  `expect.py --runner build/ports/runner/cider` 验收。
- 负例的 runner 拒绝退出码/错误文本契约尚未固定，`expect.py --case negative` 仅断言
  非零退出且 stdout 为空；具体 `ImageStatus` 值由 `make_macho.py` 自检及 A5/集成测试核对。
