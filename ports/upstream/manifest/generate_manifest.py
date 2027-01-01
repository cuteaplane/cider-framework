#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate or verify the Cider upstream-kernel integration manifest.

The manifest locks the read-only upstream iDroid commit/tree and records the
classification, owner, patch rationale and upstream git blob SHA-1 for every
kernel compilation unit in the 57-file upstream list. 45 files are compiled in
place (29 direct + 16 patched); 12 are
excluded/replaced by Cider platform components.

Usage:
  python3 ports/upstream/manifest/generate_manifest.py            # write
  python3 ports/upstream/manifest/generate_manifest.py --check    # verify
  CIDER_UPSTREAM_REPO=/path/to/iDroid python3 ... generate_manifest.py
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

UPSTREAM_COMMIT = "1d3faa5824a24e01d8e4f6dd60ac62a5e602fa2a"
UPSTREAM_KERNEL_TREE = "7284baf79023148f15a4909f5f27581f08220845"
DOWNSTREAM_BASELINE_COMMIT = UPSTREAM_COMMIT
DOWNSTREAM_SNAPSHOT_COMMIT = "b387dcbef35d4d7d78b40cfd51d12d2b793dcef6"

# Keep source order identical to the upstream CMakeLists.txt unit order.
SOURCES = [
    {
        "name": "log.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "普通宿主上下文中输出，信号入口只记定长事件。",
    },
    {
        "name": "darwin.cpp",
        "classification": "patched",
        "owner": "cider",
        "patch_reason": "is_macos_sealed_guest_path 放行已建模为可写卷的 /System/Volumes/Preboot。",
        "verification_focus": "复用 errno、标志和结构转换，核验 x86_64 LP64 布局。",
    },
    {
        "name": "diskimage.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "与上游同步直编，验证链接与单测回归。",
    },
    {
        "name": "cred.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "凭据随上游进程对象管理。",
    },
    {
        "name": "path.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "配置唯一客体根，测试绝对链接、相对链接和越根拒绝。",
    },
    {
        "name": "device_id.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "与上游同步直编，验证链接与单测回归。",
    },
    {
        "name": "rlimit.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "与上游同步直编，验证链接与单测回归。",
    },
    {
        "name": "identity.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留设备资料和 macOS 模式识别，Intel CPU 身份集中到 B3。",
    },
    {
        "name": "bsd.cpp",
        "classification": "patched",
        "owner": "K1",
        "patch_reason": "授权后将 Intel Apple80211 电源设置接入宿主；c.x()[29] 换 frame_pointer()；隔离 rewrite_tpidrro、ISA、AVC，固定映射走 A4。 与 ARM64 共用 gettimeofday 壁钟采样及 Darwin LP64 timeval 编码。 与 ARM64 BSD/VFS 共用纯 host 返回值及 Darwin errno 转换（仍使用上游 darwin::err）。",
        "verification_focus": "调用真实 idroid::trap::bsd/mach，与 K3 约定受管映射入口，与 K2 约定帧生命周期。 保留旧采样失败结果策略，核验双 ABI 编码等价。 双 ABI host-result 差分验证，宿主 syscall 及其权限路径不变。",
    },
    {
        "name": "bsd_aio.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留异步 I/O 和通知，接宿主线程工厂。",
    },
    {
        "name": "bsd_lock.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留文件锁和竞争处理，测试 fork。",
    },
    {
        "name": "bsd_fd.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "共享文件表、状态锁与关闭生命周期。",
    },
    {
        "name": "bsd_sysctl.cpp",
        "classification": "patched",
        "owner": "K4",
        "patch_reason": "HWCAP_*、ARM 机型和 16384 架构项取 B3，保留通用 MIB、长度及拷贝处理。",
        "verification_focus": "验证数字及名称查询；保留上游唯一 trap::copy_in/out 强定义。",
    },
    {
        "name": "bsd_proc.cpp",
        "classification": "patched",
        "owner": "K3",
        "patch_reason": "仅按高低地址过滤宿主 maps 会误收宿主映射，逐段查目标进程的客体映射表。",
        "verification_focus": "进程映射快照，提供唯一固定映射事务。",
    },
    {
        "name": "bsd_fs.cpp",
        "classification": "patched",
        "owner": "K8",
        "patch_reason": "do_getattrlist 支持 FSOPT_ATTR_CMN_EXTENDED（ATTR_CMNEXT_NOFIRMLINKPATH/RELPATH/EXT_FLAGS），并补齐 /dev 节点 devfs fsid。 与 ARM64 共用纯 Darwin attrlist 字段尺寸及 vnode type ABI。 与 ARM64 BSD/VFS 共用纯 host 返回值及 Darwin errno 转换（仍使用上游 darwin::err）。",
        "verification_focus": "保留 APFS 属性和目录布局，覆盖长路径、inode 和 SSV；NOFIRMLINKPATH/EXT_FLAGS 路径属性与无宿主路径泄漏。 穷举验证 LP64 字段尺寸和 vnode 类型等价，保留原授权及拷贝路径。 双 ABI host-result 差分验证，宿主 syscall 及其权限路径不变。",
    },
    {
        "name": "sysv_sem.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "与上游同步直编，验证链接与单测回归。",
    },
    {
        "name": "sysv_shm.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "System V 共享内存的附加、分离和进程退出。",
    },
    {
        "name": "bsd_net.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "Android DNS 套接字不可达时已有 resolve4_linux_dns 分支。保留已连接时的否定答复。",
    },
    {
        "name": "bsd_if.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "对照 Intel 路由消息偏移、打包和 MTU。",
    },
    {
        "name": "bsd_misc.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "由公共时基常量统一时间换算。",
    },
    {
        "name": "fileport.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "核验私有 fd 上限、跨进程传递和回收。",
    },
    {
        "name": "fsevents.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "文件事件订阅、过滤和读取。",
    },
    {
        "name": "codesign.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "解析头 FAT 选择复用 B2，保证签名与执行切片相同。",
    },
    {
        "name": "mach.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "接收正编号、八槽参数和真实 Ctx。验证消息向量及嵌套指针边界。",
    },
    {
        "name": "mig.cpp",
        "classification": "patched",
        "owner": "K4",
        "patch_reason": "改 kb / 16、整段预留扣减、CPU 类型及子类型、host_page_size 和 note_copy；x86_64 下 MIG 202 返回 4096 与正确架构；2800-2899 段增加 Cider 显示 MIG 预分发钩子（完整 Cider 构建以强引用链接显示适配器，独立内核用弱引用在无适配器时跳过）。 MIG 201/202 与 200 的 HOST_PREFERRED_USER_ARCH 通过架构中立只读主机信息适配接口，在原 IPC 权限检查及对象解析后读取当前同步派发范围的客体版本、VM 页尺寸及 loader 确认的体系架构；未提供适配器或相应字段时沿用原 native 分派，未确认 guest slice 时不伪造 CPU 信息。翻译进程的自身 vm_remap 在校验任务端口后使用客体地址空间，避免把客体地址当作宿主映射；IOKit 异步完成由延迟答复端口返回。",
        "verification_focus": "验证 MIG 202 页面/CPU 字段与 host/task MIG 服务；IOKit 延迟答复不再生成第二条同步消息；检查翻译进程 mach_vm_remap 的任务端口、旧版 44 字节参数、可执行页复制与原子替换，以及 mach_vm_region 和递归查询返回的客体范围、权限与对象标识。",
    },
    {
        "name": "ipc.cpp",
        "classification": "patched",
        "owner": "cider",
        "patch_reason": "通过 GuestMemoryProvider 快照 inline 与 OOL 输入，按客体页释放发送方指定的范围，接收时按映射凭据回滚并写入辅助头。异步 GPU 完成通知按端口代际投递一次性回复；保留内核自产 payload 和 native 路径。翻译线程延迟接收时在锁内记录空队列序号及接收权身份，状态变化时通过共享通知字唤醒原接收任务。",
        "verification_focus": "唯一端口和消息队列，保留 MIG 转发、权利转移和超时；合成普通 inline/OOL 数据、端口数组、guarded 描述符，验证发送预验、接收映射及权利回滚、即时/零超时行为和 native 路径。验证端口代际、接收权转移、端口集合变化和竞争接收后的重新等待，以及跨进程回复在空闲调度器上的唤醒。",
    },
    {
        "name": "kcdata.cpp",
        "classification": "patched",
        "owner": "K3",
        "patch_reason": "回溯与崩溃快照通过客体 copyin/copyout 传输，翻译进程在自己的地址空间分配并按映射凭据回滚。",
        "verification_focus": "检查 kcdata 快照内容、失效句柄和翻译映射失败后的回滚。",
    },
    {
        "name": "iosurface.cpp",
        "classification": "patched",
        "owner": "K7",
        "patch_reason": "按 16 KiB 对齐 state 和 surface RAM；翻译执行时由客体 VM 与宿主分别映射同一段设备内存，按客体像素地址登记 GPU 访问，保留 native 路径。",
        "verification_focus": "验证状态页、像素和种子共享，映射代际、跨进程引用、GPU 注册与 fork 清理。",
    },
    {
        "name": "scaler.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "CPU 像素转换，验证 stride、色彩和边界。",
    },
    {
        "name": "gpu.cpp",
        "classification": "patched",
        "owner": "K7",
        "patch_reason": "实现 DisplayPipe、显存探测和 GL surface；翻译执行时在客体 VM 预留 GPU 地址窗口，按设备文件偏移共享块。通过套接字对端 pidfd 跨 PID 命名空间检测 gpu-host 存活。",
        "verification_focus": "验证 DisplayPipe 事务和 VBL、共享块映射及失效凭据、关闭与 fork、宿主退出检测。",
    },
    {
        "name": "shm.cpp",
        "classification": "patched",
        "owner": "K4",
        "patch_reason": "cntvct_el0/yield 在 x86_64 下切换为 commpage::absolute_time()/pause；保留共享锁、futex 和退出协调。",
        "verification_focus": "共享锁超时与时钟频率成对替换。",
    },
    {
        "name": "sandbox.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "与上游同步直编，验证链接与单测回归。",
    },
    {
        "name": "sem.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留信号量和唤醒，测中断、取消、超时。",
    },
    {
        "name": "proc.cpp",
        "classification": "patched",
        "owner": "K5",
        "patch_reason": "为 Intel Wi-Fi 和显示器设置扩展选择会话适配库。末端改为中性进程入口，补充稀疏映射统计。共享 dyld 发布点在通知 NOTE_EXEC 前可安装启动挂起，并复用进程恢复等待。由 K5 识别映像持有的共享缓存描述符。",
        "verification_focus": "核对映像、缓存及进程表。初次 spawn 不发 NOTE_EXEC，挂起的 SETEXEC 发布映像后须等待恢复再进入客体。CLOEXEC_DEFAULT 保留封存的 dyld 基线，其他高位客体描述符仍按原规则关闭。",
    },
    {
        "name": "memobj.cpp",
        "classification": "patched",
        "owner": "K3",
        "patch_reason": "MREMAP_FIXED、MAP_FIXED、maps 枚举统一走受管映射接口。隔离 ARM 指令缓存通知。翻译执行时一并导出无拷贝别名，按映射生命周期复用整页共享内存条目。",
        "verification_focus": "宿主哨兵页、读写权限、跨区间失败和回滚。首次及重复导出时保持已有别名一致，检查只读权限、独立快照及地址复用。",
    },
    {
        "name": "iokit.cpp",
        "classification": "patched",
        "owner": "cider",
        "patch_reason": "接入 Intel 会话的 USB、蓝牙枚举与热插拔通知及显示器背光；适配 HID/AGDC/IOClassNameOverride/ReimsGraphics；翻译执行时校验 Registry、metadata、IOGPU、DisplayPipe 及异步方法的参数与客体缓冲区，按客体 Mach 时钟发布移动显示刷新间隔，延迟答复 GPU 完成等待，避免阻塞客体调度器。无 provider 时继续 native 服务。",
        "verification_focus": "先验真实 Registry 服务、AGDC/DisplayPipe 与精准 16.16 HID 指针事件；合成校验同步普通 metadata guest 地址域、失败不回退宿主指针及未实现服务边界。",
    },
    {
        "name": "battery.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留状态和通知，宿主无数据时不启用采集。",
    },
    {
        "name": "cellular.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "蜂窝网络设备状态。",
    },
    {
        "name": "bluetooth.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "与上游同步直编，验证链接与单测回归。",
    },
    {
        "name": "bluetooth_audio.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "与上游同步直编，验证链接与单测回归。",
    },
    {
        "name": "sensors.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留状态，定位等外设默认关闭。",
    },
    {
        "name": "torch.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "初始化共享状态，缺后端时不发布可用设备。",
    },
    {
        "name": "wifi.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留报告和事件，控制套接字显式启用。",
    },
    {
        "name": "hostlink.cpp",
        "classification": "patched",
        "owner": "K7",
        "patch_reason": "GCC x86 无 __fp16，改用可移植半精度类型并加类型检查及二进制半精度转换测试。",
        "verification_focus": "无显示设备和 CPU 路径。",
    },
    {
        "name": "kevent.cpp",
        "classification": "patched",
        "owner": "K6",
        "patch_reason": "沿用 UnRosetta2 线程调度器的 workloop 过期 owner 清理和状态查询接口。",
        "verification_focus": "保留 kqueue、定时器、网络事件和工作队列通知。kMaxKnotes 是容量。",
    },
]

EXCLUDED = [
    {
        "name": "main.cpp",
        "owner": "K0",
        "reason": "入口、选项、ARM seccomp 和外设启动由 runner/boot 取代，复用初始化顺序。",
    },
    {
        "name": "avc.cpp",
        "owner": "K7",
        "reason": "两处 yield、x18、原子选项和固件地址表；禁用该回调路径和设备能力。",
    },
    {
        "name": "vm.cpp",
        "owner": "K3",
        "reason": "连续预留和位图不能直接扩到 47 位稀疏空间；由 A4 GuestMemory 承接，补跨进程共享和回收接口。",
    },
    {
        "name": "loader.cpp",
        "owner": "K5",
        "reason": ".pc、ARM 切片及指令重写；由 A5/B1/B2/D1/D2 实现相同加载接口。",
    },
    {
        "name": "pacga.cpp",
        "owner": "K1",
        "reason": "纯软件认证运算，Intel 客体不需要 ARM PACGA；编译期移除调用。",
    },
    {
        "name": "commpage.cpp",
        "owner": "K4",
        "reason": "HWCAP_FPHP 等 ARM 特征和页面布局改用 B3。",
    },
    {
        "name": "counter.cpp",
        "owner": "K4",
        "reason": "cntfrq_el0、isb、cntvct_el0 改用 B3 校准时钟。",
    },
    {
        "name": "signals.cpp",
        "owner": "K2",
        "reason": "glibc 与内核 sigcontext 类型重定义、ARM 信号帧；由 A2/B4 补 Darwin 信号语义。",
    },
    {
        "name": "isa_compat.cpp",
        "owner": "K1",
        "reason": "fpsimd_context、.regs、ARM 指令仿真；Intel 在编译期移除调用。",
    },
    {
        "name": "entry.S",
        "owner": "K2",
        "reason": "bl、msr 和 x 寄存器不可汇编；由 A1/A2/A6 加受控访存入口。",
    },
    {
        "name": "trap.cpp",
        "owner": "K1",
        "reason": ".pc、.regs、x16、PSTATE；由 A3 接真实分发器，保留重启、退出和信号约定。",
    },
    {
        "name": "threads.cpp",
        "owner": "K6",
        "reason": "ARM 线程状态和入口；由 B4 承接生命周期，保留注册协议，优先从上游提取可共享的工作队列策略。",
    },
]


def run_git(repo: Path, *args: str) -> str:
    cp = subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        check=False,
    )
    if cp.returncode != 0:
        raise RuntimeError(f"git -C {repo} {' '.join(args)} failed: {cp.stderr.strip()}")
    return cp.stdout


def object_source(preferred: Path, repo: Path, commit: str) -> Path:
    """Return a git dir that contains `commit`: the preferred read-only
    upstream checkout when it has the commit, otherwise the downstream repo
    object store (the fetched upstream history merged into main)."""
    try:
        run_git(preferred, "cat-file", "-e", f"{commit}^{{commit}}")
        return preferred
    except RuntimeError:
        run_git(repo, "cat-file", "-e", f"{commit}^{{commit}}")
        return repo


def upstream_blobs(upstream: Path) -> dict[str, str]:
    out = run_git(upstream, "ls-tree", "-r", UPSTREAM_COMMIT, "kernel/")
    blobs: dict[str, str] = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        meta, path = line.split("\t", 1)
        parts = meta.split()
        if len(parts) != 3 or parts[1] != "blob":
            continue
        blobs[path] = parts[2]
    return blobs


def build_manifest(repo: Path, upstream: Path) -> dict:
    source = object_source(upstream, repo, UPSTREAM_COMMIT)
    tree = run_git(source, "rev-parse", f"{UPSTREAM_COMMIT}:kernel").strip()
    if tree != UPSTREAM_KERNEL_TREE:
        raise RuntimeError(
            f"upstream kernel tree mismatch: got {tree}, expected {UPSTREAM_KERNEL_TREE}"
        )
    subject = run_git(source, "log", "-1", "--format=%s", UPSTREAM_COMMIT).strip()
    blobs = upstream_blobs(source)

    if len(SOURCES) != 45:
        raise RuntimeError(f"expected 45 compiled sources, got {len(SOURCES)}")
    direct = [s for s in SOURCES if s["classification"] == "direct"]
    patched = [s for s in SOURCES if s["classification"] == "patched"]
    if len(direct) != 29 or len(patched) != 16:
        raise RuntimeError(
            f"expected 29 direct + 16 patched, got {len(direct)} + {len(patched)}"
        )
    if len(EXCLUDED) != 12:
        raise RuntimeError(f"expected 12 excluded sources, got {len(EXCLUDED)}")

    source_entries = []
    seen = set()
    for item in SOURCES:
        name = item["name"]
        path = f"kernel/{name}"
        if path not in blobs:
            raise RuntimeError(f"upstream file missing at {UPSTREAM_COMMIT}: {path}")
        if name in seen:
            raise RuntimeError(f"duplicate source entry: {name}")
        seen.add(name)
        source_entries.append(
            {
                "name": name,
                "path": path,
                "classification": item["classification"],
                "owner": item["owner"],
                "patch_reason": item["patch_reason"],
                "verification_focus": item["verification_focus"],
                "upstream_blob_sha1": blobs[path],
            }
        )

    excluded_entries = []
    for item in EXCLUDED:
        name = item["name"]
        path = f"kernel/{name}"
        if path not in blobs:
            raise RuntimeError(f"upstream file missing at {UPSTREAM_COMMIT}: {path}")
        if name in seen:
            raise RuntimeError(f"file listed as both included and excluded: {name}")
        seen.add(name)
        excluded_entries.append(
            {
                "name": name,
                "path": path,
                "owner": item["owner"],
                "reason": item["reason"],
                "upstream_blob_sha1": blobs[path],
            }
        )

    snapshot = DOWNSTREAM_SNAPSHOT_COMMIT
    try:
        snapshot = run_git(repo, "rev-parse", DOWNSTREAM_SNAPSHOT_COMMIT).strip()
    except RuntimeError:
        pass

    return {
        "schema_version": 1,
        "framework": "Cider Framework",
        "upstream_repository": "tiann/iDroid",
        "upstream_commit": UPSTREAM_COMMIT,
        "upstream_commit_subject": subject,
        "upstream_kernel_tree": UPSTREAM_KERNEL_TREE,
        "downstream_baseline_commit": DOWNSTREAM_BASELINE_COMMIT,
        "downstream_snapshot_commit": snapshot,
        "source_root": "kernel",
        "compile_target": "cider_upstream_kernel_objs",
        "policy": {
            "compile_in_place": True,
            "no_ports_copies": True,
            "min_byte_identical_cpp": 29,
            "direct_byte_identical_required": True,
            "toolchains": ["gcc-15.2.0", "clang-21.1.8"],
        },
        "counts": {
            "compiled_total": len(source_entries),
            "direct": len(direct),
            "patched": len(patched),
            "excluded": len(excluded_entries),
            "upstream_units_total": len(source_entries) + len(excluded_entries),
        },
        "sources": source_entries,
        "excluded": excluded_entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--upstream",
        type=Path,
        default=Path(
            os.environ.get(
                "CIDER_UPSTREAM_REPO",
                "/home/cuteaplane/.gemini/antigravity/scratch/weishu-idroid-ikernel/iDroid",
            )
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().with_name("upstream_manifest.json"),
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parents[3]
    manifest = build_manifest(repo, args.upstream.resolve())
    rendered = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"

    if args.check:
        if not args.output.exists():
            print(f"manifest missing: {args.output}", file=sys.stderr)
            return 1
        if args.output.read_text(encoding="utf-8") != rendered:
            print(f"manifest out of date: {args.output}", file=sys.stderr)
            return 1
        print(f"manifest OK: {args.output} ({manifest['counts']['compiled_total']} compiled)")
        return 0

    args.output.write_text(rendered, encoding="utf-8")
    print(
        f"wrote {args.output}: {manifest['counts']['compiled_total']} compiled "
        f"({manifest['counts']['direct']} direct + {manifest['counts']['patched']} patched), "
        f"{manifest['counts']['excluded']} excluded"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
