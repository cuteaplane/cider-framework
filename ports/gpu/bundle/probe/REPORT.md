# Cider Framework A9 (`bundle-check`) 预检报告

- **基线**：`cider-framework` commit `5f8c017`（`feat(ports): complete Phase 1A end-to-end cider runner integration`）
- **探测宿主机**：Linux x86_64（`uname -s`=`Linux`，`uname -m`=`x86_64`）
- **探测脚本**：`ports/gpu/bundle/probe/probe.sh`（只读；不改仓库、不下载、不访问网络）
- **实测结果**：`PASS=38`，`MISSING=13`，`BLOCKED=10`；默认退出码 `0`（探测执行成功），`--strict` 退出码 `2`

---

## 1. 结论摘要

1. **上游锁与补丁清单完整，但上游工作副本未检出**
   - `gpu/sources.lock` 的 SHA-256 为 `24dd4f8f5bd017b31a49263d0f0fc2551f2fe64f0c8c04a518b749782156ed5f`，与 `ports/upstream.lock` 一致；`reims-vgpu`/`metal2vulkan`/`libadrenotools`/`mesa` 四个 pin 与 `ports/upstream.lock` 一致。
   - 补丁系列自洽：`reims-vgpu` **35/35**、`metal2vulkan` **47/47**、`mesa` **1/1**；无缺失、无孤立、无重复，`reims-vgpu/prepare.sh` 与 `android-as-linux.py` 存在。
   - **但 `work/src` 不存在**（`reims-vgpu`、`metal2vulkan` 等均未 clone），因此当前无法应用补丁、构建库或编译 `gpu-host`；需后续执行 `scripts/gpu-sources.sh`（需要网络拉取 pinned commit）。

2. **Guest `reims-graphics.bundle`（x86_64 Mach-O）在本机 Linux x86_64 上是硬阻塞（BLOCKED）**
   - `scripts/build-gpu.sh` 的 `build_bundle()` 三条路径均写死了非 x86_64 目标或 Apple 工具：
     - iOS 默认 bundle：`xcrun --sdk iphoneos`、`-arch arm64e`、`-miphoneos-version-min`、`sed MacOSX→iPhoneOS`、`codesign`、`-framework IOGPU`（第 64–116 行）；
     - watchOS bundle：`-arch arm64e`、`xcrun vtool -set-build-version watchos`（第 120–134 行）；
     - macOS bundle：`make ... PACKAGE_ARCHS="arm64e arm64" package`（第 135–141 行，硬编码点在 **第 138 行**）。
   - 私有框架链接桩 `gpu/bundle/compat/IOGPU.framework/IOGPU.tbd` 仅声明 `targets: [ arm64e-ios ]`、导出类 `IOGPUMetalDevice`（install-name `/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU`），**无 x86_64 target**。
   - 本机没有 macOS/iOS SDK 与 Xcode 工具：无 `xcrun`、`codesign`、`vtool`、Apple `lipo`；ObjC++ 编译 `#import <Metal/Metal.h>` 失败（`'Metal/Metal.h' file not found`）；Mach-O 链接失败（`ld64.lld: error: library not found for -lSystem`）。
   - Clang 21.1.8 仅能生成 headerless 的 Mach-O x86_64 `.o`；无法在缺少 Apple SDK/framework 的 Linux 主机上合规构建 Metal bundle。**禁止下载/收录 Apple SDK/二进制**，因此 Guest bundle 必须交给合规 macOS + Xcode/SDK 主机构建，或作为外部 Mac 产物提供。

3. **桌面 Linux `gpu-host`（x86_64-unknown-linux-gnu）可行，但当前需先补齐源与移植两项**
   - 宿主机基础工具链齐全：GCC/G++ 15.2.0、Clang/Clang++ 21.1.8、CMake 4.2.3、Ninja 1.13.2、Make 4.4.1、pkg-config 2.5.1、Python 3.14.4（PyYAML 6.0.3、packaging 26.0）、flex 2.6.4、bison 3.8.2、wayland-scanner 1.24.0、llvm-ar/lld/ld64.lld/llvm-lipo。
   - Wayland/DRM 开发栈齐全：`wayland-client`/`wayland-server` 1.24.0、`libdrm` 2.4.134、`xkbcommon` 1.13.1，头文件 `/usr/include/wayland-client.h`、`/usr/include/drm/drm.h` 均在。
   - Vulkan 运行时可用：`libvulkan.so.1`（1.4.341）加载成功，`vkEnumerateInstanceVersion` 返回 `1.4.341`；Mesa 9 个 ICD JSON 含 `lvp_icd.json`（lavapipe，`libvulkan_lvp.so` 存在），可做无 GPU 的软件 Vulkan 验证。
   - 缺失/需补：
     - **Rust 默认工具链未选定**：已安装唯一工具链 `1.100.0-x86_64-unknown-linux-gnu`（rustc/cargo 1.100.0），且该工具链已含 `x86_64-unknown-linux-gnu` 与 `aarch64-linux-android` 两个 target；但 plain `rustc`/`cargo` 报错（无 default toolchain），需 `rustup default 1.100.0-x86_64-unknown-linux-gnu` 或 `RUSTUP_TOOLCHAIN=1.100.0-x86_64-unknown-linux-gnu`。
     - **系统 Vulkan 开发头缺失**：`libvulkan-dev` 未装（无 `/usr/include/vulkan/vulkan.h`、无 unversioned `libvulkan.so`、无 `pkg-config vulkan`）；NDK r29 sysroot 里有 Android 版 `vulkan/vulkan.h` 但非系统头。另缺 `vulkaninfo`、`glslangValidator`/`glslc`/`spirv-val`。
     - **`gpu/host` 代码/脚本面向 Android arm64**：`scripts/build-gpu.sh` 的 `build_lib`/`build_host` 写死 `T=aarch64-linux-android` 与 NDK 编译器、`-lmediandk -lnativewindow -landroid`（第 159 行；shim 第 215 行同理），无 `x86_64-unknown-linux-gnu` 分支；`gpu/host/display_out.hpp:15-18` 直接 include Android NDK 头（`<android/data_space.h>`、`<android/hardware_buffer.h>`、`<android/native_window.h>`、`<media/NdkImageReader.h>`），且 `gpu/host/gpu-host.cpp:99` 无条件 include 它。
     - **上游源/头缺失**：`work/src/reims-vgpu` 与 `metal2vulkan` 未检出（`reims_vgpu.h`、`reims_graphics_wire.h`、`RgfxContextSlots.hpp`、`guest/kext/src` 均缺），NDK 的 `gpu/env.sh` 默认路径 `$HOME/dev/env/android-sdk/ndk/29.0.14206865` 不存在（实际 NDK r29 位于 `~/Android/Sdk/ndk/r29`，设置 `ANDROID_NDK` 可用，但仅用于 Android arm64 基线，不是桌面 Linux x86_64 必需）。
     - 可选 Turnip 路径需要额外 `meson`、Python `mako`（当前缺失）与 `glslangValidator` 等；非核心 `gpu-host` 必需。

4. **首个可复现阻塞点与 Phase 3 建议**
   - **最先可复现的本地阻塞点（两条线都受影响）**：`work/src` 缺失 + Rust 默认工具链未配置，导致连 `libreims_vgpu.so`/host 头文件都无法产出。复现：`ls work/src`（不存在）、`rustc --version`（rustup no default toolchain 错误）。
   - **Guest bundle 的硬阻塞点**：Linux 主机无 macOS/Xcode SDK（`xcrun` 不存在；Metal/Foundation/IOKit/IOSurface 头与 `-lSystem` 缺失），叠加 `build-gpu.sh` 与 `IOGPU.tbd` 的 arm64e/arm64 硬编码。
   - **推荐 Phase 3 分线**：
     - **先做（本机可执行）**：宿主机侧协议验证——检出 pinned sources、选定 Rust 工具链、补 `libvulkan-dev`（及可选 Vulkan 工具）、为 `build-gpu.sh`/`gpu-host` 增加 **headless `x86_64-unknown-linux-gnu`** 构建分支（编译期隔离 `display_out.hpp` 或提供 Linux Wayland 后端），链接系统 Vulkan loader 使用 lavapipe，基于 `kernel/gpu_link.h` 与 `kernel/display_link.h` 的 SOCK_SEQPACKET 协议做客户端/服务端协议级验证（`kHello`/`kOpen`/`kAttach`/`kMethod`/`kEvent*`/`kSurface*`/`kSwap`）。这可先验证 Phase 3 的 host 协议/ABI，无需等待 guest bundle。
     - **合规 Mac/SDK 产出 Guest bundle**：在具备 Xcode + macOS SDK（支持 x86_64 slice）的合规 Mac 上检出 pins 并应用补丁；新增/修改 x86_64 打包分支（如 `PACKAGE_ARCHS="x86_64"`，检查 `guest/bundle/Makefile` 的 `ARCH`/`Info.plist`/`codesign` 行为），补充 `IOGPU.tbd` 或 macOS bundle 所需的 x86_64 私有框架链接桩 target；用 `xcrun --sdk macosx clang++ -arch x86_64` 编译链、ad-hoc `codesign`，并以 `file`/`lipo -info` 确认 `x86_64` Mach-O。不得把 Apple SDK/二进制提交入仓库。
     - 若无可用合规 Mac，则 Phase 3 以「Linux x86_64 host 协议/运行时先行 + Guest bundle 作为外部合规 Mac 产物」作为 gate，不把 Linux 交叉构建 Apple framework 当作阻塞路径。

---

## 2. 探测脚本与退出码约定

运行方式：

```sh
bash ports/gpu/bundle/probe/probe.sh            # 默认：探测完成即退出 0
bash ports/gpu/bundle/probe/probe.sh --strict   # 存在 MISSING/BLOCKED 时退出 2
```

退出码严格区分 **脚本执行状态** 与 **各子项状态**：

| 退出码 | 含义 |
| --- | --- |
| `0` | 探测脚本成功执行完成（默认模式；子项可有 `MISSING`/`BLOCKED`，状态见 stdout） |
| `1` | 致命错误：用法错误、仓库根/必需探测输入缺失、内部错误 |
| `2` | 仅 `--strict`：探测执行完成，但至少一项为 `MISSING` 或 `BLOCKED` |

子项状态定义：

- `PASS`：已核实存在/可用，或核实为 x86_64 干净的路径；
- `MISSING`：依赖、源码或配置缺失，可通过安装/检出/设置解决；
- `BLOCKED`：当前主机/当前脚本下不兼容或不可满足（例如 macOS SDK-only 路径、写死非 x86_64 arch、Android-only 宿主代码），需要移植或合规 Mac 主机。

脚本只读：不写仓库、不运行联网 clone、不在仓库内产生构建产物；仅用 `mktemp -d` 在临时目录做 clang smoke 测试，退出时 `trap` 清理。

---

## 3. 详细探测发现

### 3.1 上游锁与补丁清单

`gpu/sources.lock` 解析结果：

| source | URL | pinned commit |
| --- | --- | --- |
| `reims-vgpu` | `https://github.com/steelbrain/reims-vgpu` | `35ae0d81e4ed4563c852cbee201f7913cca32817` |
| `metal2vulkan` | `https://github.com/steelbrain/metal2vulkan` | `13d88d6e636b3b8052906604d8ec29a11eb212ec` |
| `libadrenotools` | `https://github.com/bylaws/libadrenotools` | `8fae8ce254dfc1344527e05301e43f37dea2df80` |
| `mesa` | `https://gitlab.freedesktop.org/mesa/mesa.git` | `fe24cbaefe403aad62f8f4705612a68cbf68cc9a` |

校验结论：

- `sha256(gpu/sources.lock)` = `24dd4f8f5bd017b31a49263d0f0fc2551f2fe64f0c8c04a518b749782156ed5f`，与 `ports/upstream.lock` 的 `sources_lock_sha256` 匹配，且 `[gpu]` 四个 pin 完全一致。
- 补丁系列：
  - `gpu/patches/reims-vgpu/series`：35 行，磁盘 35 个 `.patch`，列出的 patch 全部为 regular file（非 symlink），无 orphan/dup；`prepare.sh`（可执行）与 `android-as-linux.py` 存在。
  - `gpu/patches/metal2vulkan/series`：47 行，磁盘 47 个 `.patch`，无 orphan/dup。
  - `gpu/patches/mesa/series`：1 行，磁盘 1 个 `.patch`，无 orphan/dup。
- 架构相关补丁检查：`bundle-compare-unchanged-shadow-chunks-with-NEON.patch` 中 NEON 代码位于 `#if defined(__aarch64__) && defined(__ARM_NEON)` 保护内，x86_64 走回退路径；不是 x86_64 编译阻断点。
- `work/src` 状态：`reims-vgpu`、`metal2vulkan`（必需）与 `libadrenotools`、`mesa`（可选，用于 `--driver`/`--adapt`/Turnip）全部不存在。`scripts/gpu-sources.sh` 需要网络拉取 pinned commits 并应用补丁；未执行前无法验证补丁可应用性与上游 `guest/bundle/Makefile`、`rust-toolchain.toml`/Cargo manifest 细节。

### 3.2 Guest `reims-graphics.bundle`（x86_64 Mach-O）构建条件

目标产物：面向 x86_64 macOS 客体的 `reims-graphics.bundle`（macOS 的 `Contents/MacOS` 布局；Cider Phase 3 的 x86_64 Mach-O 要求）。相关构建逻辑在 `scripts/build-gpu.sh` 的 `build_bundle()`：

| 路径/项目 | 当前实现 | x86_64 影响 |
| --- | --- | --- |
| iOS 默认 bundle（`build/gpu/bundle`） | `xcrun --sdk iphoneos --show-sdk-path`；`-arch arm64e`；`-miphoneos-version-min=27.0`；`-framework Metal/Foundation/IOKit/IOSurface` + `-framework IOGPU`；`sed MacOSX→iPhoneOS`；`codesign --force --sign -`（`scripts/build-gpu.sh:64-116`） | 写死 `arm64e` + iOS SDK；不可生成 x86_64 Mach-O |
| watchOS bundle（`build/gpu/bundle-watch`） | 复用 `arm64e` 对象；`xcrun vtool -set-build-version watchos ...`；`sed MacOSX→WatchOS`；`codesign`（`120-134`） | 非 x86_64；watchOS-only，与 Phase 3 无关但同脚本内硬编码 |
| macOS bundle（`build/gpu/bundle-mac`） | `make -C "$SRC" -j"$JOBS" BUILD="$M/build" PACKAGE_ARCHS="arm64e arm64" package`（`135-141`，硬编码在 **138 行**） | 兼容布局路径正确，但 `PACKAGE_ARCHS` 写死 `arm64e arm64`，必须改为 `x86_64`（并核实上游 Makefile 的 `ARCH`/`Info.plist`/部署目标/codesign） |
| 私有框架链接桩 `gpu/bundle/compat/IOGPU.framework/IOGPU.tbd` | `targets: [ arm64e-ios ]`；`objc-classes: [ IOGPUMetalDevice ]`；install-name `/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU` | 仅 `arm64e-ios`，无 x86_64 target；若 x86_64 bundle 仍需 `IOGPU`/`IOGPUMetalDevice` 链接桩，需扩展 target 并用合规 SDK 验证符号 |
| `gpu/bundle/compat/RgfxIOSPrefix.h` | 重定义 `API_UNAVAILABLE` 并 `#import <Metal/Metal.h>`、`#include <IOKit/IOKitLib.h>`/`IOReturn.h` | 依赖 Apple SDK 头文件；当前 Linux 主机不存在 |
| macOS x86 profile | `gpu/patches/reims-vgpu/bundle-on-iOS-the-device-is-an-A15-s-to-the-system-s.patch` 中 `forGuest(metalHasArchitecture)` 在非 iOS 返回 `kX86Mac (10002)` / `kX86Mac12 (10001)` | 源码层已存在 x86 Mac GPU profile 分支（`#if TARGET_OS_IPHONE` 仅影响 iOS A15 profile）；仍需编译验证 |
| NEON 优化 | `bundle-compare-unchanged-shadow-chunks-with-NEON.patch` 有 `__aarch64__` 保护；Rust `copied` patch 用 `cfg(target_arch = "aarch64")`/`not(target_arch = "aarch64")` | x86_64 有回退路径，不是编译阻断 |
| Apple Metal 工具链 | `crates/reims-vgpu-vulkan/build.rs` 在 Mac 上调用 `xcrun -sdk macosx metal`（patch `A-Mac-without-Xcode-s-Metal-toolchain-builds-from-th.patch` 提供 `RVG_COMMITTED_METALLIBS=1` opt-in，用提交的 metallibs） | 库构建可在无 Xcode Mac 上走 committed metallibs；但 guest bundle 本身仍取决于 macOS SDK `xcrun clang++`/framework/ObjC++ 编译与 Makefile，不能绕过 Apple SDK |

本机 Apple SDK/Xcode 探测实测：

- `xcrun`、`codesign`、`vtool`、Apple `lipo` 均不在 PATH；无 `/Applications/Xcode*`、`/Library/Developer/CommandLineTools`、`~/osxcross`、`/opt/osxcross`、`/usr/share/SDKs`。
- `clang -target x86_64-apple-macos11 -c smoke.c` **成功**，`file` 输出 `Mach-O 64-bit x86_64 object, flags:<|SUBSECTIONS_VIA_SYMBOLS>`（说明 LLVM 后端可生成 x86_64 Mach-O 目标文件）。
- `clang -target x86_64-apple-macos11 -c smoke.m`（`#import <Metal/Metal.h>`）**失败**：`fatal error: 'Metal/Metal.h' file not found`。
- `clang -target x86_64-apple-macos11 -fuse-ld=lld smoke.o` **失败**：`ld64.lld: error: library not found for -lSystem`。
- 结论：**Guest bundle 在本机 Linux x86_64 为硬 `BLOCKED`**；需要合规 macOS + Xcode/SDK（含 Metal/Foundation/IOKit/IOSurface 框架与 x86_64 支持）。不能在 Linux 上绕过 Apple SDK，也不得把 Apple SDK/二进制纳入仓库。

### 3.3 桌面 Linux `gpu-host`（x86_64-unknown-linux-gnu）构建条件

目标是让 `gpu/host/gpu-host.cpp`（及 `reims-vgpu` host library、`metal2vulkan` runtime）在桌面 Linux x86_64 上编译运行，经 unix socket 提供 GPU 服务。

#### 3.3.1 宿主机工具链（实测齐全项）

- 编译器：`gcc`/`g++` 15.2.0，`clang`/`clang++` 21.1.8。
- 构建：`cmake` 4.2.3、`ninja` 1.13.2、`make` 4.4.1、`pkg-config` 2.5.1。
- 其他工具：`python3` 3.14.4（`yaml` 6.0.3、`packaging` 26.0 可导入；`mako` 缺失）、`flex` 2.6.4、`bison` 3.8.2、`wayland-scanner` 1.24.0、`llvm-ar`、`lld`、`ld64.lld`、`llvm-lipo`、`llvm-objdump`。
- Rust：`rustup` 可用；唯一 toolchain `1.100.0-x86_64-unknown-linux-gnu`（`rustc 1.100.0`、`cargo 1.100.0`），已安装 target：`x86_64-unknown-linux-gnu`、`aarch64-linux-android`。**无 default toolchain**（plain `rustc`/`cargo` 报 rustup 错误）→ 需 `rustup default 1.100.0-x86_64-unknown-linux-gnu` 或 `export RUSTUP_TOOLCHAIN=1.100.0-x86_64-unknown-linux-gnu`。注意 `work/src/reims-vgpu` 可能自带 pinned dated nightly（`gpu/README.md` 说明），检出后需按该 working copy 的 `rust-toolchain.toml` 用 `rustup` 安装对应 nightly 及 target。
- Android NDK（基线 arm64 用，不是桌面 Linux x86_64 必需）：`gpu/env.sh` 默认的 `$HOME/dev/env/android-sdk/ndk/29.0.14206865` 不存在，但实际 NDK r29（`Pkg.Revision = 29.0.14206865`）位于 `~/Android/Sdk/ndk/r29`，含 `aarch64-linux-android33-clang`、`llvm-ar`、`llvm-strip`、`ld.lld` 与 sysroot。若需保留基线 Android arm64 `lib`/`host` 构建，设置 `ANDROID_NDK=$HOME/Android/Sdk/ndk/r29`。

#### 3.3.2 Vulkan / Mesa / Wayland / DRM

- 运行时 loader：`/usr/lib/x86_64-linux-gnu/libvulkan.so.1 -> libvulkan.so.1.4.341`；`vkEnumerateInstanceVersion` 返回 `1.4.341`。
- ICD：`/usr/share/vulkan/icd.d` 共 9 个 JSON，包含 `lvp_icd.json` → `libvulkan_lvp.so`（lavapipe 软件 Vulkan 1.4.354 可用）；其余含 intel/radeon/asahi/nouveau 等，但无物理 GPU 也可用 lavapipe 验证。
- **缺失开发包**：`libvulkan-dev` 未装 → `/usr/include/vulkan/vulkan.h`、`/usr/include/vulkan/vulkan_core.h` 缺失，无 unversioned `libvulkan.so`，`pkg-config vulkan` 失败。NDK r29 sysroot 内有 `vulkan/vulkan.h`，但属于 Android sysroot，不能替代桌面 Linux 系统头（可用于临时声明，但 Phase 3 应安装发行版 `libvulkan-dev`）。
- **缺失工具**：`vulkaninfo`（`vulkan-tools`）、`glslangValidator`/`glslc`（`glslang-tools`）、`spirv-val`（`spirv-tools`）均缺失；这些是验证/工具需求，不是 `gpu-host` 核心链接硬依赖。
- Wayland/DRM 开发栈：`wayland-client 1.24.0`、`libdrm 2.4.134`、`xkbcommon 1.13.1` 的 pkg-config 与头文件（`/usr/include/wayland-client.h`、`/usr/include/drm/drm.h`）均就绪；`wayland-scanner` 就绪。桌面 Linux 显示后端（Wayland/X11）的依赖已基本具备（当前 `gpu-host` 尚未实现该后端，见下）。

#### 3.3.3 `gpu-host` 源码与脚本中的桌面 Linux 缺口

1. **上游源与生成头缺失**：`scripts/build-gpu.sh` 的 `build_host()` 依赖 `reims-vgpu/crates/reims-vgpu-graphics/include/reims_graphics_wire.h`、`reims-vgpu/crates/reims-vgpu-c/include/reims_vgpu.h`、`RgfxContextSlots.hpp`、`guest/kext/src`，以及 `build_lib` 产出的 `libreims_vgpu.so`。当前 `work/src` 不存在 → `host-upstream-headers`/`work-src-*` 均为 `MISSING`。
2. **构建脚本没有 x86_64 Linux 分支**：
   - `build_lib`：`T=aarch64-linux-android`（第 35 行），`cargo rustc --release --target $T ...`（第 44/46 行），harness 用 `$CC_aarch64_linux_android`（第 55 行）。
   - `build_host`：`$CXX_aarch64_linux_android ... -lmediandk -lnativewindow -landroid`（第 156–160 行），链接 Android 专属库。
   - `build_record` 也用 NDK 编译器（第 171 行）；`build_shim`/`build_turnip` 同样面向 Android arm64（第 201–215 行）。
   - 需要在 Phase 3 增加 `x86_64-unknown-linux-gnu` 的 `build_lib`/`build_host` 路径（使用宿主 gcc/clang 与系统 Vulkan loader），不要影响上游 `gpu/` 红线范围外的文件（Phase 3 再明确归属）。
3. **Android-only `display_out.hpp`**：
   - `gpu/host/display_out.hpp:15-18` 直接 include `<android/data_space.h>`、`<android/hardware_buffer.h>`、`<android/native_window.h>`、`<media/NdkImageReader.h>`；
   - `gpu/host/gpu-host.cpp:99` 无条件 `#include "display_out.hpp"`，尽管 `--display` 是可选开关（`display_out_ == nullptr` 时不走显示逻辑）；
   - `build_host` 链接 `-lmediandk -lnativewindow -landroid`（第 159 行）。
   - 桌面 Linux 无这些 Android 库；Phase 3 最小改动是给 `display_out.hpp` 加编译期开关（如 `CIDER_GPU_HEADLESS`/Linux 空实现），让 `gpu-host --gpu SOCKET` 无显示模式可先用协议客户端验证；后续再按需实现 Wayland/DRM 显示后端（开发包已齐全）。
4. **`vulkan_adapt.c` / `vulkan_shim.c` 可选路径**：需要 `<vulkan/vulkan.h>` 与 `libadrenotools/include/adrenotools/driver.h`；后者随 `work/src/libadrenotools` 缺失。核心 Linux host 不需要 `--driver`/`--adapt`，系统 Vulkan + lavapipe 足够。
5. **协议层已可独立验证**：`kernel/gpu_link.h`（`igpu-link` SOCK_SEQPACKET 协议：`kHello/kOpen/kAttach/kMethod/kEventPort/kEventExport/kEventImport/kEventUnname/kEventWait/kEventSignal/kPresent/kSurfaceRam/kSurfaceLock/kSurfaceGone/kSwap`）与 `kernel/display_link.h` 已在仓库内，不依赖 Apple SDK；这为“宿主机侧协议客户端先行验证”提供了稳定接口。
6. **上游 Linux 支持线索**：`gpu/patches/metal2vulkan` 的指纹夹具包含 `gate-lavapipe-x86_64`、`lavapipe`、`nvidia-rtx50-linux` 等；`Runtime-import-host-memory-non-coherently-on-PanVK-t.patch` 用 `cfg!(all(target_os = "android", target_arch = "aarch64"))` 限定 Android aarch64 行为；说明上游 `metal2vulkan` 存在 Linux x86_64 + lavapipe 路径（检出 `work/src` 后需实测确认）。`gpu/patches/reims-vgpu` 也有针对 Linux host 的 `Surface-pages-on-a-host-whose-page-is-smaller-than-c` 等补丁。

### 3.4 两个目标条件对照

| 维度 | 桌面 Linux `gpu-host` (x86_64-unknown-linux-gnu) | Guest `reims-graphics.bundle` (x86_64 Mach-O) |
| --- | --- | --- |
| 宿主平台要求 | 本机 Linux x86_64 | macOS + Xcode + macOS SDK（x86_64 slice） |
| 当前本机状态 | 工具链/Wayland/Vulkan loader+lavapipe 就绪；缺源、缺 `libvulkan-dev`、缺 x86_64 构建分支与 Linux display/headless 移植 | **BLOCKED**：无 `xcrun`/SDK/framework/codesign/vtool；arm64e/arm64 硬编码 |
| 上游源 | 需 `work/src/{reims-vgpu,metal2vulkan}`（网络 clone） | 同左 + Mac 主机检出 |
| 关键硬编码 | `scripts/build-gpu.sh`: `T=aarch64-linux-android`、NDK 编译器、`-lmediandk -lnativewindow -landroid`；`display_out.hpp` Android 头 | `scripts/build-gpu.sh`: `-arch arm64e`、`iphoneos`、`PACKAGE_ARCHS="arm64e arm64"`（138 行）、`IOGPU.tbd` `targets: [ arm64e-ios ]` |
| 特殊私有依赖 | 无（系统 Vulkan loader + lavapipe 可替代；adrenotools/Turnip 可选） | `Metal`/`Foundation`/`IOKit`/`IOSurface` + 私有 `IOGPU`（`IOGPUMetalDevice` 链接桩） |
| 可行解法 | 修工具链选择、检出源、安装 `libvulkan-dev`、加 Linux x86_64 headless 构建路径 | 合规 Mac/SDK 构建；或作为外部 Mac 产物 |

---

## 4. 首个可复现阻塞点与 Phase 3 推荐解法

### 4.1 首个可复现阻塞点（按触发顺序）

1. **P0（立即可复现，阻断两条线的基础构建）**：`work/src` 未检出 + Rust 无默认 toolchain。
   - 复现：
     ```sh
     test -d work/src/reims-vgpu || echo "MISSING work/src/reims-vgpu"
     rustc --version   # error: rustup could not choose a version of rustc to run ... no default is configured
     ```
   - 解决：`rustup default 1.100.0-x86_64-unknown-linux-gnu`（或 `RUSTUP_TOOLCHAIN=1.100.0-x86_64-unknown-linux-gnu`）；网络可用时运行 `scripts/gpu-sources.sh reims-vgpu metal2vulkan`（必要时按 `work/src/reims-vgpu` 的 `rust-toolchain.toml` 补装 pinned nightly 与 target）。
2. **P0（Guest bundle 的硬平台阻塞）**：Linux x86_64 上没有 macOS/Xcode SDK 与 Apple 工具链，且构建路径写死 `arm64e`/`arm64` 和 `arm64e-ios` 的 `IOGPU.tbd`。
   - 复现：
     ```sh
     command -v xcrun codesign vtool lipo   # 全部缺失
     clang -target x86_64-apple-macos11 -c smoke.m  # #import <Metal/Metal.h> -> file not found
     ```
   - 解决：合规 macOS + Xcode/SDK 构建（见 4.2）；不要在 Linux 上伪造/下载 Apple SDK。
3. **P1（桌面 Linux host 移植项）**：`scripts/build-gpu.sh` 无 `x86_64-unknown-linux-gnu` 分支；`display_out.hpp`/`build_host` 绑定 Android NDK；缺系统 `libvulkan-dev`。这些均可在本机通过安装包与 Phase 3 移植解决，不构成平台不可能。

### 4.2 Phase 3 推荐解法

**路线 A（先行，本机 Linux x86_64 可完成）：宿主机侧协议/运行时验证**

1. 选定 Rust 工具链（`rustup default 1.100.0-x86_64-unknown-linux-gnu` 或 `RUSTUP_TOOLCHAIN`）；`scripts/gpu-sources.sh reims-vgpu metal2vulkan` 拉取 pinned 源并应用补丁（确认 `work/src` 存在、`gpu-sources.sh` 校验通过）。
2. 安装缺失系统开发包：`libvulkan-dev`（必需，提供 `/usr/include/vulkan/vulkan.h` 与 `-lvulkan` 链接），按需 `vulkan-tools glslang-tools spirv-tools`；可选 Turnip 驱动才需 `meson`/Python `mako`/`glslangValidator`。
3. 为 `reims-vgpu` 增加 Linux x86_64 构建（`x86_64-unknown-linux-gnu` target / git patch crates；确认 `RVG_COMMITTED_METALLIBS=1` 用于无 Metal 编译器的宿主库构建），产出 `libreims_vgpu.so`、`reims-vgpu-compile`、头文件。
4. 为 `gpu-host` 增加 Linux x86_64 构建分支：替换/编译期隔离 `display_out.hpp`（先做 `--no-display`/headless 模式，不需 Android `libmediandk/libnativewindow/libandroid`），链接系统 Vulkan loader；用 `mesa-vulkan-drivers` 的 lavapipe 初始化设备。
5. 依据 `kernel/gpu_link.h`，实现/运行宿主机侧协议客户端（SOCK_SEQPACKET 连接 `@name` 或路径 socket，`kHello/kOpen/kAttach/kMethod` 等）对 `gpu-host` 做无 Guest bundle 的协议验证；用 `kernel/display_link.h` 可同样验证显示链接帧握手（headless 模式下可先验证 swap 控制路径/返回码）。
6. 通过后，再补 Wayland/DRM 显示后端（`libwayland-dev`/`libdrm-dev`/`xkbcommon` 已就绪）。

**路线 B（Guest bundle 产物，需合规 Mac）：合规 Mac/SDK 构建 x86_64 `reims-graphics.bundle`**

1. 在合规 macOS 主机安装 Xcode + macOS SDK（支持 x86_64 target，版本能力满足 reims-vgpu `guest/bundle` 的需求；`build-gpu.sh` 目前默认 `IOS_MIN:-27.0`/watchOS `27.0`，macOS 路径需按 SDK 实际版本验证）。
2. 检出 pinned `reims-vgpu`/`metal2vulkan` 并应用 `gpu/patches`；检查 `guest/bundle/Makefile` 中 `PACKAGE_ARCHS`/`ARCH`/`Info.plist` 与编译 flags。
3. 为 x86_64 构建路径调整下游构建脚本（不把 Apple SDK/二进制入仓）：将 `PACKAGE_ARCHS="arm64e arm64"`（`scripts/build-gpu.sh:138`）改为 `PACKAGE_ARCHS="x86_64"`（或按需 universal 但含 `x86_64`），确认 `xcrun --sdk macosx clang++ -arch x86_64` 编译 ObjC++ `.mm` 与 `.cpp`、`-isysroot`/deployment target 正确；如 macOS bundle 仍链接 `-framework IOGPU`，将 `gpu/bundle/compat/IOGPU.framework/IOGPU.tbd` 的 targets 扩展到 `x86_64-macos`（或确认 macOS SDK/私有框架处理方式）并验证 `IOGPUMetalDevice` 链接符号。
4. 验证产物：`file build/gpu/bundle-mac/reims-graphics.bundle/Contents/MacOS/reims-graphics` 或 `lipo -info` 显示 `x86_64`；ad-hoc `codesign --force --sign -` 成功；用 `otool -L` 检查 `Metal/Foundation/IOKit/IOSurface/IOGPU` 依赖符合预期；按需在 macOS 上运行 `guest/bundle` 的 peer/测试目标（`make ... peer-test-build` 等，需上游源确认）。
5. 交付边界：Guest bundle 作为 Phase 3 的外部/合规 Mac 产物或 Mac CI artifact，Linux x86_64 主机侧以路线 A 先行验证协议与运行时。

---

## 5. 复现命令与附录：实测输出

复现命令：

```sh
bash ports/gpu/bundle/probe/probe.sh
bash ports/gpu/bundle/probe/probe.sh --strict   # 预期 exit 2（当前存在 MISSING/BLOCKED）
```

以下为在 commit `5f8c017` 的 Linux x86_64 宿主机上实际运行 `bash ports/gpu/bundle/probe/probe.sh` 的完整输出（退出码 `0`）：

```text
Cider Framework A9 probe (read-only)
repo_root=/home/cuteaplane/.gemini/antigravity/scratch/cider-framework
baseline_commit=5f8c017
host=Linux x86_64
mode=default

== 1. upstream lock and patch series ==
[PASS   ] sources-lock-pins                  4 pinned sources parsed (reims-vgpu=35ae0d81e4ed, metal2vulkan=13d88d6e636b, libadrenotools=8fae8ce254df, mesa=fe24cbaefe40); reims-vgpu/metal2vulkan match requested pins
[PASS   ] upstream-lock-integrity            sha256(gpu/sources.lock)=24dd4f8f5bd0 matches ports/upstream.lock; 4 pins consistent
[MISSING] work-src-reims-vgpu                absent at /home/cuteaplane/.gemini/antigravity/scratch/cider-framework/work/src/reims-vgpu (run scripts/gpu-sources.sh; requires network clone)
[MISSING] work-src-metal2vulkan              absent at /home/cuteaplane/.gemini/antigravity/scratch/cider-framework/work/src/metal2vulkan (run scripts/gpu-sources.sh; requires network clone)
[MISSING] work-src-libadrenotools            absent at /home/cuteaplane/.gemini/antigravity/scratch/cider-framework/work/src/libadrenotools (optional: --driver/--adapt or Turnip only)
[MISSING] work-src-mesa                      absent at /home/cuteaplane/.gemini/antigravity/scratch/cider-framework/work/src/mesa (optional: --driver/--adapt or Turnip only)
[PASS   ] patch-series-reims-vgpu            valid series: 35 listed = 35 patch files, 0 orphan/dup
[PASS   ] patch-series-metal2vulkan          valid series: 47 listed = 47 patch files, 0 orphan/dup
[PASS   ] patch-series-mesa                  valid series: 1 listed = 1 patch files, 0 orphan/dup
[PASS   ] patch-prepare-metadata             gpu/patches/reims-vgpu/{prepare.sh,android-as-linux.py} present
[PASS   ] patch-arch-guards                  NEON shadow-chunk optimization is guarded by __aarch64__/__ARM_NEON; x86_64 path falls back

== 2. macOS bundle build path and Apple SDK ==
[PASS   ] bundle-build-entry                 build_bundle() present; outputs build/gpu/bundle (iOS arm64e), build/gpu/bundle-watch (watchOS), build/gpu/bundle-mac (macOS Contents/MacOS)
[BLOCKED] bundle-ios-watch-arm64e            scripts/build-gpu.sh lines 13,64,66,80,106,109,113,115,122,124,127,128,131,133,135,138: hardcodes xcrun/iphoneos/-arch arm64e/-miphoneos-version-min/IOGPU/watchOS vtool; no x86_64 Mach-O path
[BLOCKED] bundle-macos-arch                  scripts/build-gpu.sh:138 hardcodes PACKAGE_ARCHS="arm64e arm64" -> needs x86_64 (and Makefile/Info.plist verification)
[BLOCKED] compat-iogpu-tbd                   IOGPU.tbd has only (targets: [ arm64e-ios ]); (objc-classes: [ IOGPUMetalDevice ]); (install-name: '/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU'); no x86_64 target (arm64e-ios-only link stub)
[PASS   ] compat-ios-prefix                  RgfxIOSPrefix.h present (imports <Metal/Metal.h>, IOKit/IOKitLib.h; requires Apple SDK headers)
[BLOCKED] sdk-xcrun                          xcrun not found (requires macOS host with Xcode/Command Line Tools SDK; Linux host cannot build Metal/ObjC++ bundle)
[BLOCKED] bundle-sdk-frameworks              no macOS/iOS SDK found for required frameworks: Metal Foundation IOKit IOSurface + private IOGPU (compat/IOGPU.framework/IOGPU.tbd)
[BLOCKED] xcode-sign-tools                   missing Apple/macOS tools: codesign vtool lipo (needed for bundle ad-hoc signing/codesign; llvm-lipo/ld64.lld present but no SDK/sign tools)
[PASS   ] clang-macho-x86_64-object          clang 21.1.8 (6ubuntu1) emits Mach-O x86_64 object: Mach-O 64-bit x86_64 object, flags:<|SUBSECTIONS_VIA_SYMBOLS>
[BLOCKED] objc-metal-sdk-smoke               x86_64-apple-macos11 ObjC++ Metal compile failed: /tmp/cider-bundle-probe.Punm3G/smoke.m:1:9: fatal error: 'Metal/Metal.h' file not found
[BLOCKED] macho-link-smoke                   Mach-O link fails without macOS SDK libSystem: ld64.lld: error: library not found for -lSystem

== 3. Linux x86_64 toolchain and desktop host readiness ==
[PASS   ] host-linux-x86_64                  uname: Linux x86_64
[PASS   ] tool-gcc                           gcc at /usr/bin/gcc: gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0
[PASS   ] tool-gxx                           g++ at /usr/bin/g++: g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0
[PASS   ] tool-clang                         clang at /usr/bin/clang: Ubuntu clang version 21.1.8 (6ubuntu1)
[PASS   ] tool-clangxx                       clang++ at /usr/bin/clang++: Ubuntu clang version 21.1.8 (6ubuntu1)
[PASS   ] tool-cmake                         cmake at /usr/bin/cmake: cmake version 4.2.3
[PASS   ] tool-ninja                         ninja at /usr/bin/ninja: ninja 1.13.2
[PASS   ] tool-make                          make at /usr/bin/make: GNU Make 4.4.1
[PASS   ] tool-pkg-config                    pkg-config at /usr/bin/pkg-config: 2.5.1
[PASS   ] tool-python3                       python3 at /usr/bin/python3: Python 3.14.4
[PASS   ] tool-wayland-scanner               wayland-scanner at /usr/bin/wayland-scanner: wayland-scanner 1.24.0
[PASS   ] tool-llvm-ar                       llvm-ar at /usr/bin/llvm-ar: Ubuntu LLVM version 21.1.8
[PASS   ] tool-lld                           lld at /usr/bin/lld: lld is a generic driver.
[PASS   ] tool-llvm-lipo                     llvm-lipo at /usr/bin/llvm-lipo: llvm-lipo
[PASS   ] tool-flex                          flex: flex 2.6.4
[PASS   ] tool-bison                         bison: bison (GNU Bison) 3.8.2
[MISSING] rust-toolchain-default             plain rustc/cargo fail (no default toolchain); installed=[1.100.0-x86_64-unknown-linux-gnu]; fix: rustup default 1.100.0-x86_64-unknown-linux-gnu or export RUSTUP_TOOLCHAIN=1.100.0-x86_64-unknown-linux-gnu
[PASS   ] rust-target-linux-x86_64           toolchain 1.100.0-x86_64-unknown-linux-gnu has target x86_64-unknown-linux-gnu
[PASS   ] rust-target-android-arm64          toolchain 1.100.0-x86_64-unknown-linux-gnu has target aarch64-linux-android (baseline build_lib target)
[MISSING] ndk-env-path                       gpu/env.sh default/ANDROID_NDK missing: /home/cuteaplane/dev/env/android-sdk/ndk/29.0.14206865 (r29 exists at ~/Android/Sdk/ndk/r29; set ANDROID_NDK for Android arm64 builds)
[PASS   ] ndk-r29                            NDK r29 at /home/cuteaplane/Android/Sdk/ndk/r29 (revision 29.0.14206865; aarch64-linux-android33-clang + sysroot vulkan.h present)
[PASS   ] python-yaml                        python3 module yaml importable
[PASS   ] python-packaging                   python3 module packaging importable
[MISSING] python-mako                        python3 module mako missing (mako needed only for Mesa/Turnip build)
[MISSING] tool-meson                         meson not in PATH (needed only for Mesa/Turnip driver build)
[PASS   ] vulkan-loader                      loader /usr/lib/x86_64-linux-gnu/libvulkan.so.1; vkEnumerateInstanceVersion rc=0 version=1.4.341
[MISSING] vulkan-dev-headers                 libvulkan-dev missing: /usr/include/vulkan/vulkan.h and unversioned libvulkan.so absent; pkg-config vulkan not found (NDK sysroot has /home/cuteaplane/Android/Sdk/ndk/r29/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/vulkan/vulkan.h, not system header)
[PASS   ] vulkan-icd-lavapipe                Mesa ICDs present (9 JSONs); lvp_icd.json -> libvulkan_lvp.so exists (software Vulkan fallback usable)
[MISSING] vulkaninfo                         vulkaninfo not in PATH (optional; libvulkan.so.1 probe used instead)
[MISSING] shader-tools                       missing: glslangValidator glslc spirv-val (install glslang-tools / spirv-tools; needed for shader validation, not core host link)
[PASS   ] pkg-wayland-client                 pkg-config wayland-client=1.24.0; cflags/libs available
[PASS   ] pkg-libdrm                         pkg-config libdrm=2.4.134; cflags/libs available
[PASS   ] pkg-xkbcommon                      pkg-config xkbcommon=1.13.1; cflags/libs available
[PASS   ] headers-wayland-drm                /usr/include/wayland-client.h and /usr/include/drm/drm.h present
[PASS   ] host-kernel-headers                kernel/gpu_link.h and kernel/display_link.h present in repo
[MISSING] host-upstream-headers              need work/src checkout; missing: reims-vgpu/crates/reims-vgpu-c/include/reims_vgpu.h reims-vgpu/crates/reims-vgpu-graphics/include/reims_graphics_wire.h reims-vgpu/crates/reims-vgpu-graphics/include/RgfxContextSlots.hpp reims-vgpu/guest/kext/src
[BLOCKED] host-display-android-only          gpu/host/display_out.hpp:15,16,17,18 includes Android NDK headers (<android/data_space.h>, <android/hardware_buffer.h>, <android/native_window.h>, <media/NdkImageReader.h>); build-gpu.sh:159,215 pass Android-only link flags (-lmediandk/-lnativewindow/-landroid) -> desktop Linux x86_64 host needs Linux/headless display backend or compile guard
[BLOCKED] host-build-linux-x86_64-target     scripts/build-gpu.sh has no x86_64-unknown-linux-gnu target: T=aarch64-linux-android and NDK compilers at lines 35,44,46,55,156,171,208,210,212; desktop Linux host needs x86_64 build branch
[MISSING] host-adrenotools-optional          libadrenotools header absent (/home/cuteaplane/.gemini/antigravity/scratch/cider-framework/work/src/libadrenotools/include/adrenotools/driver.h); only needed for optional --driver/--adapt shim, not core Linux Vulkan host

== summary ==
PASS=38 MISSING=13 BLOCKED=10
MISSING_ITEMS=work-src-reims-vgpu work-src-metal2vulkan work-src-libadrenotools work-src-mesa rust-toolchain-default ndk-env-path python-mako tool-meson vulkan-dev-headers vulkaninfo shader-tools host-upstream-headers host-adrenotools-optional
BLOCKED_ITEMS=bundle-ios-watch-arm64e bundle-macos-arch compat-iogpu-tbd sdk-xcrun bundle-sdk-frameworks xcode-sign-tools objc-metal-sdk-smoke macho-link-smoke host-display-android-only host-build-linux-x86_64-target
probe_execution=COMPLETED
strict_gate=NOT_ENFORCED
```

---

## 6. 局限与检出上游后的复核项

- 本报告基于未检出 `work/src` 的仓库状态；补丁无法实际 `git am`/编译，上游 `guest/bundle/Makefile`、`crates/*/Cargo.toml`、`rust-toolchain.toml` 与 `metal2vulkan` 的 Linux x86_64 支持需在 `scripts/gpu-sources.sh` 后实测。
- `clang -target x86_64-apple-macos11 -c` 仅验证了 LLVM 后端能输出 x86_64 Mach-O 目标文件；Apple SDK/框架链接、Metal 着色器编译、ObjC++ ARC 运行库与 `codesign` 均需合规 macOS 主机验证。
- `libvulkan-dev` 安装及 `metal2vulkan`/`reims-vgpu` 在 Linux x86_64 的 Cargo/Rust 编译需以实际 `cargo` 构建日志复核；本探测不联网、不安装包、不生成构建产物。
