#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate or verify the Cider upstream-kernel integration manifest.

The manifest locks the read-only upstream iDroid commit/tree and records the
classification, owner, patch rationale and upstream git blob SHA-1 for every
kernel compilation unit in the 46-file upstream list. 34 files are compiled in
place (23 direct + 11 patched after the bsd_fs.cpp correctness patch; 25/34
byte-identical to upstream, >= the 24 minimum); 12 are excluded/replaced by
Cider platform components.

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

UPSTREAM_COMMIT = "10075dd9d0260b9cb114ad88dde5fe994d5ba7f2"
UPSTREAM_KERNEL_TREE = "b32114763c178c6cf1845c4406af26b83a6e6abe"
DOWNSTREAM_BASELINE_COMMIT = "10075dd9d0260b9cb114ad88dde5fe994d5ba7f2"
DOWNSTREAM_SNAPSHOT_COMMIT = "75491525b617ca40a1ff440f566c4c82caae4199"

# Metadata transcribed from section 2 of upstream_kernel_reuse_plan.md.
# Keep source order identical to the upstream CMakeLists.txt unit order.
SOURCES = [
    # --- 24 direct (直) files: must remain byte-identical to upstream ---
    {
        "name": "log.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "普通宿主上下文中输出，信号入口只记定长事件。",
    },
    {
        "name": "darwin.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "复用 errno、标志和结构转换，核验 x86_64 LP64 布局。",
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
        "name": "identity.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留设备资料和 macOS 模式识别，Intel CPU 身份集中到 B3。",
    },
    # --- 10 patched (补) files: local neutral platform seams only ---
    {
        "name": "bsd.cpp",
        "classification": "patched",
        "owner": "K1",
        "patch_reason": "c.x()[29] 换 frame_pointer()；隔离 rewrite_tpidrro、ISA、AVC，固定映射走 A4。",
        "verification_focus": "调用真实 idroid::trap::bsd/mach，与 K3 约定受管映射入口，与 K2 约定帧生命周期。",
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
        "patch_reason": "do_getattrlist: honour FSOPT_ATTR_CMN_EXTENDED by reading the forkattr field as CMNEXT and packing ATTR_CMNEXT_NOFIRMLINKPATH/RELPATH as attrreference paths (fseventsd crash). Correctness patch; direct 24->23, unchanged 26->25 (>=24 policy holds).",
        "verification_focus": "保留 APFS 属性和目录布局，覆盖长路径、inode 和 SSV；NOFIRMLINKPATH 路径属性、混合属性顺序、相对偏移、短缓冲与无宿主路径泄漏。",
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
        "patch_reason": "改 kb / 16、整段预留扣减、CPU 类型及子类型、host_page_size 和 note_copy；x86_64 下 MIG 202 返回 4096 与正确架构。",
        "verification_focus": "验证 MIG 202 页面/CPU 字段与 host/task MIG 服务。",
    },
    {
        "name": "ipc.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "唯一端口和消息队列，保留 MIG 转发、权利转移和超时。",
    },
    {
        "name": "iosurface.cpp",
        "classification": "patched",
        "owner": "K7",
        "patch_reason": "共享 surface 映射经 A4 预留校验，保留对象和引用管理。",
        "verification_focus": "保留 IOKit/GPU/IOSurface 服务，先覆盖无显示设备和 CPU 路径。",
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
        "patch_reason": "区分私有保留区和客体映射，固定替换要求所有权证明。保留 GPU 协议。",
        "verification_focus": "先覆盖无显示设备和 CPU 路径。",
    },
    {
        "name": "shm.cpp",
        "classification": "patched",
        "owner": "K4",
        "patch_reason": "cntvct_el0/yield 在 x86_64 下切换为 commpage::absolute_time()/pause；保留共享锁、futex 和退出协调。",
        "verification_focus": "共享锁超时与时钟频率成对替换。",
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
        "patch_reason": "末端改为中性进程入口，补充稀疏映射统计。保留 exec、spawn、进程表和等待。",
        "verification_focus": "承接 g_exe_path、映像及缓存接口，按上游 exec 次序接入 A1。",
    },
    {
        "name": "memobj.cpp",
        "classification": "patched",
        "owner": "K3",
        "patch_reason": "MREMAP_FIXED、MAP_FIXED、maps 枚举统一走受管映射接口。隔离 ARM 指令缓存通知。",
        "verification_focus": "宿主哨兵页、读写权限、跨区间失败和回滚。",
    },
    {
        "name": "iokit.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "先验真实 Registry 服务，ARM 设备树片段及未接入外设不能作为 Intel 硬件能力宣称。",
    },
    {
        "name": "battery.cpp",
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
        "verification_focus": "保留状态和通知，宿主无数据时不启用采集。",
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
        "classification": "direct",
        "owner": "none",
        "patch_reason": None,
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

    if len(SOURCES) != 34:
        raise RuntimeError(f"expected 34 compiled sources, got {len(SOURCES)}")
    direct = [s for s in SOURCES if s["classification"] == "direct"]
    patched = [s for s in SOURCES if s["classification"] == "patched"]
    if len(direct) != 23 or len(patched) != 11:
        raise RuntimeError(
            f"expected 23 direct + 11 patched (bsd_fs.cpp correctness patch), "
            f"got {len(direct)} + {len(patched)}"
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
            "min_byte_identical_cpp": 24,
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
