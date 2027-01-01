# Intel 桌面的 Linux 设备桥

在图形启动器的「会话设置」中按需开启「宿主连接」或填写 USB 接口。Wi-Fi、蓝牙、背光和 USB 权限不写入启动器配置。Wi-Fi 控制会影响宿主网络，可能中断远程会话。开启后，本次客体内能访问套接字的进程都可使用相应功能，包括关闭宿主 Wi-Fi、断开已配对设备、修改物理背光和向指定 USB 接口写数据。请只为可信客体开启。

## 启动

先按仓库说明准备只读 Intel macOS 根目录和 fwprep。以下示例从仓库根目录执行，使用本工作目录的构建。音频 HAL、系统设置适配库和 DNS 桥需要外部 macOS SDK，脚本默认从 `CIDER_FULLROOT` 下的 Command Line Tools 查找。

```bash
export CIDER_FULLROOT=/path/to/fullroot
export CIDER_BIN="$PWD/build/ports/upstream/cider"
export CIDER_PANEL_BIN="$PWD/build/ports/host/linux/panel/cider-panel-wayland"
export CIDER_AUDIO_BIN="$PWD/build/ports/host/linux/audio/cider-audio-linux"
export CIDER_AUDIO_HAL_OUT="$PWD/build/hal"
export CIDER_AUDIO_HAL="$CIDER_AUDIO_HAL_OUT/iDroidAudio.driver"
./scripts/cider-audio/build-x86_64-hal.sh
./scripts/build-hardware-settings.sh
./scripts/run-macos-desktop.sh --profile default --audio --net --wifi-control --bluetooth --brightness --usb-enumerate
```

- `--audio` 将本次构建的输出 HAL 挂载到会话中。播放器会等待 CoreAudio 打开设备，退出会话可中断等待。用 `CIDER_AUDIO_BACKEND` 选择 `auto`、`pipewire`、`pipewire-cli`、`alsa` 或 `alsa-cli`。默认自动选择，可用 `CIDER_PIPEWIRE_TARGET` 指定 PipeWire 节点名或序列号，用 `CIDER_ALSA_DEVICE` 指定 ALSA PCM 名。要求固定输出时同时指定对应后端。CLI 后端依赖 `pw-play` 或 `aplay`。不采集麦克风。
- `--wifi` 需要显式开启 `--net`。NetworkManager 提供连接状态和扫描数据。运行器通过私有 `--wifi-socket` 接收 IDWF、IDWS，处理 en0 上的 Apple80211 查询和扫描请求。每两秒检查一次连接变化，信号强度由质量百分比估算。多网卡时优先选已关联的网卡。扫描受限时返回缓存。默认只同步与扫描，不改变宿主连接。
- `--bluetooth` 使用 BlueZ，配对在 Linux 完成。蓝牙耳机的音频经宿主的音频服务输出。Wi-Fi 和蓝牙依赖 Python 3 的 `dbus` 模块及系统总线。IOKit 显示控制器及已配对设备，连接操作通过客体命令提供。
- `--brightness` 选择 `/sys/class/backlight` 下按名称排序的第一块背光，`CIDER_BACKLIGHT` 可指定名称。写权限不足时尝试 `brightnessctl`。Wayland 面板收到有效 IDPW 亮度消息时也会转发，最低设为 1%。Intel 固件未发出该消息或使用 GPU 直出时，可用客体命令调节。退出不回滚物理亮度。

## macOS 系统设置

启用 `--brightness` 或 `--net --wifi-control` 后，直接使用 macOS 15 自带的「系统设置 → 显示器」或「系统设置 → Wi-Fi」。启动器按授权把 x86_64 适配库安装到本次会话的 `/CiderHardware`，仅为对应的 `DisplaysExt.appex` 和 `Wi-Fi.appex` 选择库。保留显式的 dyld 开发者覆盖。不会安装偏好设置面板，也不会修改 Apple 的应用或共享缓存。

默认使用 `build/hardware` 下的构建，可设置 `CIDER_SETTINGS_DIR` 指向预编译库目录。未预编译时，有外部 SDK 的 Linux 主机会尝试在临时目录中用 Clang 和 ld64.lld 构建。缺少 SDK 和预编译库时会输出警告，只保留 IOKit 和命令行接口。

- 显示器页面的 `DisplayServices` 亮度能力查询、读数、步长及设置请求连接到主显示器背光。调节范围 1–100%。另外可通过 `AppleBacklightDisplay` 的 `IODisplayParameters` 调用 `IODisplayGetFloatParameter` 和 `IODisplaySetFloatParameter`。
- `--wifi-control` 包含 `--wifi`。通过 `CWFInterface` 开关宿主 Wi-Fi、扫描并切换到可用的已保存网络。关联请求异步提交，实际连接以随后收到的状态为准。只在 SSID 对应唯一可用配置时切换。新网络及同名配置请先在 Linux 上处理。桥不接收密码，不读取密钥。en0 上的 Apple80211 POWER 请求也会传到宿主，包括客体后台服务的请求。宿主权限和硬件射频开关仍然有效。退出会话不恢复网络。
- 启动器的「Wi-Fi 同步」只读。写权限需要同时开启「共享网络」「Wi-Fi 同步」和「Wi-Fi 控制」。

已在 macOS 客体中确认原版扩展加载了对应库，并通过同路径下的测试程序验证框架调用。写操作使用模拟宿主服务。扩展需要系统设置的 XPC 宿主，单独执行不能验证完整界面交互。

## 原生枚举与热插拔

`--usb-enumerate` 只读枚举 USB 拓扑和接口，不读取序列号，不打开设备文件。仅用 `--usb BUS:DEVICE:INTERFACE` 时只发布选中的设备和接口。蓝牙使用 `--bluetooth`，仅发布 BlueZ 控制器和已配对设备。设备名、地址、连接状态等快照位于会话目录，保留会话时注意隐私。

服务每约 400 毫秒重新采样，变化时原子替换快照。通过 `IOServiceAddMatchingNotification` 订阅匹配或终止事件。重新接入的设备使用新注册表 ID，旧句柄不会指向新设备。蓝牙连接状态变化会更新已配对服务实例，断开后仍能枚举到已配对记录。极短暂的插拔可能处在两次采样之间。最多发布 1024 个服务，快照上限 1 MiB。

```sh
/usr/sbin/ioreg -p IOUSB -w 0
/usr/sbin/ioreg -r -c IOUSBHostInterface -w 0
/usr/sbin/ioreg -r -c IOBluetoothHCIController -w 0
/usr/sbin/system_profiler SPUSBDataType
```

原生 `IOServiceMatching` 支持 `IOUSBHostDevice`、`IOUSBHostInterface`、旧式 USB 类名以及 `IOBluetoothDevice`。USB 数据传输仍通过下方的接口桥。蓝牙没有接管宿主 HCI 或实现 Apple 的 `bluetoothd` / `CBController` 服务，系统信息的蓝牙报告和 CoreBluetooth 应用可能仍看不到设备。

## 在 macOS 中使用

无线、背光或 USB 启用后，启动器将命令和 Unix 套接字所在的私有目录只读挂载到 `/CiderHardware`。命令依赖系统自带的 `/bin/sh` 和 `/usr/bin/nc`。一次请求为一行 ASCII，返回一行 JSON 并断开。出错时返回 `error`，命令退出码非零。保留会话时，日志可能包含网络和设备信息。

```sh
/CiderHardware/cider-hw wifi
/CiderHardware/cider-hw wifi scan
/CiderHardware/cider-hw wifi networks
/CiderHardware/cider-hw wifi join UUID
/CiderHardware/cider-hw wifi power on
/CiderHardware/cider-hw bluetooth
/CiderHardware/cider-hw bluetooth connect AA:BB:CC:DD:EE:FF
/CiderHardware/cider-hw bluetooth disconnect AA:BB:CC:DD:EE:FF
/CiderHardware/cider-hw brightness
/CiderHardware/cider-hw brightness 60
```

## USB 接口直通

1. 在宿主运行 `./scripts/run-macos-desktop.sh --list-usb`，按设备和端点核对接口。编号为十进制总线、设备和接口号，前两项各三位。只选择 `driver` 为空、当前用户有 usbfs 读写权限的空闲接口。
2. 启动时添加 `--usb 001:007:0`，将示例值替换为实际编号。服务只打开这个设备并独占一个接口。它不会解绑宿主驱动或挂载整条总线。拔出时释放接口。插回相同物理端口后，仅在非空序列号、厂商、产品、接口编号和端点一致且接口仍空闲时自动恢复直通。序列号仅在宿主内存中比较。没有序列号时须重新核对编号并启动会话，普通只读枚举仍支持热插拔。
3. 客体执行 `/CiderHardware/cider-hw usb` 查看所选设备与可用端点。也可直接连接 `/CiderHardware/control.sock` 使用下表协议。

| 请求 | 作用 |
| --- | --- |
| `usb transfer EP LENGTH` | 从所选接口的 Bulk 或 Interrupt IN 端点读取至多 LENGTH 字节 |
| `usb transfer EP HEX` | 向所选接口的 Bulk 或 Interrupt OUT 端点写十六进制数据 |
| `usb control TYPE REQUEST VALUE LENGTH` | 读取接口类或厂商请求，TYPE 为 0xa1 或 0xc1 |
| `usb control TYPE REQUEST VALUE HEX` | 写接口类或厂商请求，TYPE 为 0x21 或 0x41 |

数值可使用十进制或 `0x` 前缀。HEX 为连续的十六进制字节，空载荷用 `-`。控制请求的 wIndex 固定为选定接口号。每次最多 16 KiB，超时一秒。返回实际字节数 `count` 和读取的 `hex`。请按设备协议选择请求。暂不支持等时传输、切换配置、原生 IOUSBHost 数据传输或自动加载驱动。

## 测试

```bash
ctest --test-dir build/ports -R 'cider_x86_hardware|session|panel|pcm' --output-on-failure
python3 -B tests/host/test_run_macos_desktop.py
python3 -B -m unittest ui.test_launcher
```

测试使用模拟的总线状态、临时背光目录、USB ioctl 替身和 Unix 套接字，不会连接蓝牙设备或写真实 USB 设备。
