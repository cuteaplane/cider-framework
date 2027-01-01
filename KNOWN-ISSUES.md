# Cider Framework 已知问题与排查

如果 Cider 在你的机器上跑不起来，先看看下面有没有你碰到的情况。没找到也欢迎[提 Issue](#报告-cider-问题)！文末还保留了 [iDroid 的上游记录](#idroid-上游记录)，在 x86_64 Linux 上跑 Cider 不用对照那张手机 GPU 表。

## 命令行启动失败

| 现象 | 先检查什么 |
| --- | --- |
| 连 Intel 版的 `uname` 都跑不起来 | 先照着[首页的例子](README.md#运行-macos-程序)试一次。用 `getconf PAGESIZE` 看看结果是不是 4096，再确认内核支持 Syscall User Dispatch |
| 创建不了 `.cider-view` | 看看 macOS 根目录的**上一级**能不能写、空间够不够。别急着把系统卷挂成可写，Intel CLI 在旁边创建可写视图就够了 |
| 明明开了 `CIDER_BUILD_UNROSETTA2=ON`，怎么还提示没开？ | 看一下你跑的是哪个 `cider`。如果按[指南](docs/unrosetta2.md)另建了构建目录，`build/ports/upstream/cider` 很可能还是原来那份 Intel 运行器 |
| 自己编的 ARM64 静态程序跑不起来 | 检查 `cider-*` 会话目录是不是你的，权限是不是 0700。程序放在会话的 `root/` 下，命令里填客体看到的路径，比如 `/hello.macho` |
| ARM64e 动态程序在 dyld 阶段退出 | 核对根目录、dyld 切片、主缓存和子缓存是否配套。已有会话还需检查[材料描述符](ports/runner/README.md#arm64e-实验入口) |

## 桌面和显示

### 启动器找不到 DCommon

打开你填给 `CIDER_DCOMMON_DIR` 的目录，看看能不能找到 `Widgets/DButton.qml` 和 `Common/Style.qml`。如果还得再点进一层 DCommon，就把这一层也写进路径里。其他依赖见[图形启动器](README.md#图形启动器)。

### 点了启动，怎么没看到 Intel 桌面？

先确认你在 Wayland 会话里，再去启动器的「调试」页看看日志。如果你开了 GPU Direct，先关掉试一次。普通面板能显示的话，再检查 [Qt Wayland 的 linux-dmabuf 插件](README.md#图形加速)。

### 为什么 ARM64e 安装后默认执行 uname？

先用 `uname -m` 检查执行器。要试[桌面](docs/unrosetta2.md#桌面实验)，在「设置」中选择 GPU 宿主程序和匹配的 ARM 图形资源包，再切换到桌面模式。当前 ARM64e 桌面使用临时写入层，桌面性能仍在优化。

### 下载中断或解包失败怎么办？

在相同系统库再点一次「下载并安装」可以续传。校验失败的下载会被丢弃。先在「调试」查看日志并检查空间，下载量只包括 IPSW，解包还需要额外空间。不同版本镜像的共享缓存布局可能不同。若提示缺少 Intel 缓存，可以导入已合并的 Intel 系统目录。

## ARM64e 回归测试

我们在 `f87d9f87` 的本地工作树上用 Clang 和 Unicorn 跑测试时，有两项没过。当时没指定构建类型，换个后端或构建类型是否也能复现，还需要实测。

- `unrosetta2_runtime_wait` 的 `workloop_wake_delete` 返回 91。
- `unrosetta2_idle_workloops` 在 `idle_workloops_test.cpp` 的 `change()` 中触发断言。

想帮忙复现的话，先按 [Unicorn 构建步骤](docs/unrosetta2.md#unicorn-2)设好 `out` 并配置 CMake，然后在同一个终端里跑下面两条命令。我们也放进了一项 Mach 消息向量测试，方便对照。

```bash
cmake --build "$out" --target unrosetta2 unrosetta2_idle_workloops unrosetta2_mach_msg2_vector
ctest --test-dir "$out" --output-on-failure \
    -R '^unrosetta2_(runtime_wait|idle_workloops|mach_msg2_vector)$'
```

## 报告 Cider 问题

请把 Cider 提交号、发行版、内核版本、macOS 架构和系统 build 一起带上。你敲了什么命令、最后返回了什么退出码、出错前后打了哪些日志，这些都很有用。

跑的是 ARM64e 的话，麻烦说一下选了哪个后端。遇到显示问题，也请写上显卡、驱动、分辨率和输出模式。贴日志前记得删掉个人信息。固件、共享缓存和整个会话目录就别一起打包发上来了。

---

## iDroid 上游记录

以下保留上游 Android/iOS 项目的原始说明。版本号、设备列表和问题编号均属于 [tiann/iDroid](https://github.com/tiann/iDroid)。

Read this before reporting. Please don't open a new issue for what is listed here; if you have
something new about one, add it with your logs to the issue named.

### Camera closes on v0.10

If `ikernel.previous.log` shows `cameracaptured` stopping on
`-[RgfxRenderCommandEncoder setAlphaTestReferenceValue:]: unrecognized selector`
([#3579](https://github.com/tiann/iDroid/issues/3579)), update to
[v0.11.0](https://github.com/tiann/iDroid/releases/tag/v0.11.0) or later.
The Metal driver now handles that call ([#2962](https://github.com/tiann/iDroid/pull/2962)).
If the whole screen freezes, share logs before restarting iDroid and say whether it
happened when opening Camera, switching lenses or changing modes.

### First boot stuck (v0.1)

On v0.1, a boot that stays on the Apple logo or "Starting iOS for the first time" has three known
causes, all fixed in [v0.2](https://github.com/tiann/iDroid/releases/tag/v0.2):

- on Adreno GPUs, backboardd aborted with `Metal failed to build render pipeline` (`luma_boost_lph`,
  which needs `VK_EXT_attachment_feedback_loop_layout`): #2;
- the first boot of a new system waited for a daemon v0.1 had removed: #43;
- iconservicesagent crashed, so the Home Screen had no icons: #6.

**Uninstall v0.1 first**, then install the latest release and let it download and prepare the
firmware again: a system v0.1 prepared does not get the fixes.

### Fixed in v0.5

Seen on v0.4 and fixed in [v0.5](https://github.com/tiann/iDroid/releases/tag/v0.5), which installs
over it and keeps the iOS system; these need no new issue:

- **Safari's page stays black or white, or freezes after its first frame**, while Safari's own bar
  still answers: `com.apple.WebKit.GPU` aborted on a `TwoPlaneBlend` pipeline the GPU host refused
  (#113, #294). #152 draws those blends in the shader.
- **The boot stays on the Apple logo**, every Control widget trapping: #342, fixed by #356.
- **The screen freezes a second after the Home Screen shows** on the Adreno 740, with the phone
  getting hot: #367, fixed by #396.
- **No sound from music, videos or ringtones**: #491.
- **An IPA whose `Info.plist` is an XML property list is refused** as having no bundle identifier:
  #208, fixed by #336.
- **Flutter apps open to a black screen**: #341.

The rest of what v0.5 fixed and brought (haptics, the motion sensors, Home from Android's Back) is
in [its notes](https://github.com/tiann/iDroid/releases/tag/v0.5).

Still open in v0.5 and on `main`:

- **iOS shows Wi-Fi off and no cellular service.** iOS reaches the Internet through Android's
  connection whatever these show (#96): try a page in Safari. iOS has no cellular modem; showing
  Android's Wi-Fi in iOS is #235.
- **No network in some apps, or in all of iOS**: #210.
- **Photos draws a photo black at full size** (its thumbnail draws): #193.
- **A large Unity game (星布谷地, `PetitPlanet`) opens, shows its notice and logs in, then cannot
  download its data.** Its download is libcurl's `getaddrinfo()`, which #210 breaks; the game's own
  `Player.log` says `error=No Internet Connection` for its first API call, and the JIGUANG SDK it
  ships repeats `DNS request failed`. Login itself works because it goes through Network.framework.
  While the game is up its UI runs at about 10 fps (the completion wait, #671), and `audiomxd`
  asserts `waveform is not loaded` when the game asks for its audio.
- **Android's navigation gestures get in the way of iOS's** swipe up from the bottom and its
  swipes down from the top: #87. For the Home Screen, v0.5 takes a Back gesture from the right
  edge of the screen, or the Back button. A swipe an iOS app takes from the right edge itself
  (Safari's forward) does not reach it for that.

### How long it takes

On the test phone (Adreno 840), preparing the firmware takes about two minutes after the download,
and the first boot reaches the Home Screen in about 40 seconds; later boots take under a minute. A
first boot still short of the Home Screen after several minutes is stuck, not loading: report it
with the logs.

### What a device needs

The first-run guide checks these; a device with a red item cannot run iDroid for now, and needs
no issue.

| Requirement | Notes |
| --- | --- |
| LSE atomics | Older cores such as Cortex-A73/A53 (the Snapdragon 685's) lack them and **will not be supported**: iOS has about a million of these instructions, and doing them in software would make it too slow (#17). |
| Linux 5.13 or later, or a 5.10 kernel with the PAC key-control prctl backported (e.g. Android 5.10 GKI). Linux 4.19+ where the processor has no PAuth | Only a system update from the maker can bring a newer kernel; an app cannot (#33). |
| 6 GB of memory for iOS, 8 GB recommended | The guide lets you continue with less. Support for 4 GB is experimental. Enable memory expansion if available. Android may stop iOS when memory runs low. |
| 50 GB of free storage | |

Processors without `paca`/`pacg` (such as the Dimensity 9500): #68 removed that requirement in
[v0.3](https://github.com/tiann/iDroid/releases/tag/v0.3) (#20).

### GPU

A device whose GPU cannot draw for iOS is not supported: the setup guide stops at its GPU
step. CPU rendering can be chosen there. It is slow: animations and scrolling stutter, and
some screens and apps do not draw correctly. That is expected, and reports of it are not
looked into. Earlier versions drew on the CPU there without asking.

Android 10 is among those devices: the GPU host and its Vulkan library need Android 11 or
later, independent of the Linux kernel version.

| GPU | State |
| --- | --- |
| Adreno | Mostly supported: the test phone has an Adreno 840, and the first-boot problem on the 750, 825, 829 and 830 is fixed in v0.2. The Adreno 740 (Snapdragon 8 Gen 2), whose Qualcomm driver is below the floor, draws through Mesa's Turnip, which the package carries ([docs/gpu/adreno-740-turnip.md](docs/gpu/adreno-740-turnip.md)). Some models fail the GPU check (the Snapdragon 7 Gen 4's, #61). |
| Mali | GPU rendering has been tested on Mali-G715 (Pixel 9a and Pixel 9 Pro XL), Mali-G2 Ultra NX (Dimensity 9600 Pro), Mali-G925-Immortalis (Xiaomi 15S Pro), and Mali-G615 MC6 (motorola edge 60 pro, driver r44p1; with the main-branch floor and camera patches the GPU draws and runs without `ERROR_DEVICE_LOST`, #28). Drivers without `VK_EXT_robustness2::nullDescriptor` use guarded texture accesses (#103, #541). `logicOp` and `dualSrcBlend` are optional too: a driver without them is above the floor where it meets the rest of it, and only a pipeline that asks for another logic operation, or whose fragment function declares a second colour output (`[[color(0), index(1)]]`), whether or not a blend reads it, is refused (#28). On Mali-G615 the missing `dualSrcBlend` refuses backboardd's `fixed_frag_lph_cph` pipeline, which restarts iOS when an app is killed from the guest's multitasking view (#472). Mali GPUs whose vendor driver is below the floor can use Mesa's PanVK, which the package carries (`JimVulkan/mali-panvk` r11, [docs/gpu/mali-panvk.md](docs/gpu/mali-panvk.md)): choose PanVK in Settings → Display and graphics → GPU Driver, or let Auto fall back to it on Mali's kbase. |
| PowerVR | Supported on the C-Series (driver 26.1, tested on the Pixel 11 Pro XL) and the D-Series (DXT-48-1536 MC1, driver 26.1, tested on the Pixel 10 Pro, [docs/gpu/powervr.md](docs/gpu/powervr.md)): `shaderOutputViewportIndex` is optional (#21) and `BGRA8Unorm` storage goes through an RGBA8 view (#121). A screen opened for the first time can still stall while the driver compiles its pipelines; the pipeline cache (#22) spares the next time. Tracked in #16. |

One PowerVR D-Series limitation is known and accepted (#663): a shader that takes a derivative
(or an implicit texture LOD) of a color it fetched from the framebuffer can draw a wrong pixel
along a triangle's edge. Such a device reports `shaderTileImageReadFromHelperInvocation` false,
so the on-chip tile read (`VK_EXT_shader_tile_image`) returns Vulkan's *poison* in an edge's
helper lane, where the slower sampled path would read the correct texel. A plain
`[[color(n)]]` fetch that does not feed a derivative is unaffected; the fault needs that
narrow shader shape and a triangle edge in the same pixel.

That is the case when the guide's "Graphics" item says the GPU cannot draw for iOS. To ask for a
GPU, give its tracking issue a 👍 or write in
[Discussions](https://github.com/tiann/iDroid/discussions/categories/ideas), rather than opening
an issue.

### The signing key

The project's signing key stays private: any APK signed with it installs as an update over the
official app. Sign your own builds with your own key and package name
([TRADEMARKS.md](TRADEMARKS.md)); the official app's logs need no rebuild (#57).

### How to report

Right after the problem, before reopening the app (each boot overwrites the log), long-press
iDroid's icon → **Settings** → **Feedback and diagnostics** → **Share logs**. Attach the ZIP to a
[bug report](https://github.com/tiann/iDroid/issues/new/choose). A report without logs is closed
at once; reply to it with them and it is reopened.
