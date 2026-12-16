# Cider Framework · `ports/runner/`

Phase 1A 最小运行器边界（由集成人唯一写入）。

## 职责

- 提供 CLI 名称 `cider`，加载无动态依赖的静态 Mach-O 样例并驱动完整执行路径：
  1. 解析镜像并生成 `cider::api::ImagePlan`（`ports/arch/x86_64/image/`）。
  2. 通过 `cider::api::GuestMemory` 以 4096 字节页、半开区间 `[start, end)` 和
     `MAP_FIXED_NOREPLACE` 精确预留主映像、初始栈与 guard 区域；失败时回滚本次全部预留。
  3. 构造 `cider::api::EnterRequest`，调用编译期选定的 `ExecBackend::enter`。
  4. 在陷阱往返中把 `TrapRequest` 交给 `ports/bridge/minimal/` 分派，再将 `TrapResult`
     交回执行后端；`TrapAction::Exit` 时以客户退出码结束。
- Phase 1A 验收样例的 stdout 必须由客户代码产生，精确为 `Hello, Cider\n`，退出码 0。

- 启动时调用 `ports/runner/banner.h` 的 `print_banner()` 输出官方三行欢迎语：
  `ALL Drivers OK!` / `Hooray!` / `Welcome to Cider Framework Environment alpha 0.1.<CIDER_GIT_HASH> !`；
  `CIDER_GIT_HASH` 由 `ports/CMakeLists.txt` 通过 `git rev-parse --short HEAD` 自动读取并注入编译宏（无提交时回退 `dev`）。

## 接口边界

- 只依赖 `ports/api/{exec,trap,vm,image,cpu}.h`，不包含宿主信号帧或 ARM 寄存器定义。
- 不修改上游 `kernel/` 或 `CMakeLists.txt`；不把渲染库引入静态内核进程。
- 子目录 CMake 清单（`ports/runner/CMakeLists.txt`）落地后会被 `ports/CMakeLists.txt`
  的可选挂载点自动发现，无需修改共享清单。

## 当前状态

Phase 1A 基线占位目录，仅有本说明；运行器实现与 `cider` CLI 将在 A1–A7 合并后接入。
