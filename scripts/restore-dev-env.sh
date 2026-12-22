#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# restore-dev-env.sh — 电脑重启后一键恢复 Cider macOS 桌面开发环境。
#
# 重启后 /tmp（tmpfs）会被清空，本脚本以幂等方式恢复运行依赖：
#   1. 检查 APFS 块设备（默认 /dev/nvme0n1p5，可通过 CIDER_APFS_DEV 或 --dev 覆盖）；
#   2. 检查或按需编译 apfsroot，并将只读合并根挂载到 /tmp/mnt/fullroot；
#   3. 检查并配置 /tmp/cider-ports-build（CMake + Ninja + Clang），按需编译 cider；
#   4. 按需生成 /tmp/cider-m3-ws/registry-wake.bin 及持久化 idroid 种子（identity/platform/registry.bin/registry.version，可按需选择 Intel profile 与电池 registry）；
#   5. 按需交叉编译 x86_64 idroid-dns 联网 DNS 桥（供 --net 模式使用）；
#   6. 复用仓库持久构建中已有的 Wayland 面板，并输出清晰的下一步启动命令。
#
# 设计约束：只读使用原盘、不修改宿主机 sysctl、不提权执行；已挂载或已存在时自动跳过。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# 可通过环境变量覆盖的路径与参数
APFS_DEV="${CIDER_APFS_DEV:-/dev/nvme0n1p5}"
FULLROOT="${CIDER_FULLROOT:-/tmp/mnt/fullroot}"
APFSROOT_BIN="${CIDER_APFSROOT_BIN:-$HOME/.local/bin/apfsroot}"
APFS_FLAGS="${CIDER_APFS_FLAGS:--fullroot -hide-sep-shim}"
BUILD_DIR="${CIDER_PORTS_BUILD_DIR:-/tmp/cider-ports-build}"
WORK_DIR="${CIDER_WORK_DIR:-/tmp/cider-m3-ws}"
REGISTRY_BIN="${CIDER_REGISTRY_BIN:-$WORK_DIR/registry-wake.bin}"
IDROID_SEED_DIR="${CIDER_IDROID_SEED:-$WORK_DIR/idroid-seed}"
PLATFORM_PROFILE="${CIDER_PLATFORM_PROFILE:-${CIDER_PROFILE:-}}"
PROFILE_EXPLICIT=0
if [[ -n "$PLATFORM_PROFILE" ]]; then PROFILE_EXPLICIT=1; fi
ENABLE_BATTERY="${CIDER_BATTERY:-0}"
BATTERY_EXPLICIT=0
if [[ "$ENABLE_BATTERY" == "1" ]]; then BATTERY_EXPLICIT=1; fi
IDROID_DNS_BIN="${CIDER_IDROID_DNS_BIN:-$REPO_ROOT/build/guest-dns/idroid-dns-x86_64}"
PANEL_BIN="${CIDER_PANEL_BIN:-$WORK_DIR/build/host/linux/panel/cider-panel-wayland}"
BUILD_TYPE="${CIDER_BUILD_TYPE:-RelWithDebInfo}"
CC_BIN="${CIDER_C_COMPILER:-clang}"
CXX_BIN="${CIDER_CXX_COMPILER:-clang++}"
BUILD_TARGET="${CIDER_BUILD_TARGET:-cider}"
DO_BUILD="${CIDER_RESTORE_BUILD:-1}"
DO_REGISTRY="${CIDER_RESTORE_REGISTRY:-1}"
DO_DNS_BRIDGE="${CIDER_RESTORE_DNS_BRIDGE:-1}"
FORCE_BUILD="${CIDER_FORCE_BUILD:-0}"
DRY_RUN=0
TMP_SESS=""

cleanup() {
  if [[ -n "$TMP_SESS" && -d "$TMP_SESS" ]]; then
    rm -rf -- "$TMP_SESS"
  fi
}
trap cleanup EXIT

log_step() { echo "==> $*"; }
log_skip() { echo "[跳过] $*"; }
log_done() { echo "[完成] $*"; }
log_warn() { echo "[警告] $*" >&2; }
log_err()  { echo "[错误] $*" >&2; }

usage() {
  cat <<EOF
用法: $0 [选项]

幂等恢复重启后清空的 /tmp 开发环境（apfsroot 挂载、ports 构建目录、registry-wake.bin）。

选项:
  --dev <设备>       覆盖 APFS 块设备路径（默认: /dev/nvme0n1p5，等价于 CIDER_APFS_DEV）
  --no-build         仅检查/配置 CMake，跳过编译 cider（等价于 CIDER_RESTORE_BUILD=0）
  --no-registry      跳过 registry-wake.bin 生成（等价于 CIDER_RESTORE_REGISTRY=0）
  --profile <预设>   选择 Intel PlatformInfo 预设重新生成 idroid 种子/registry（default 或 MacBookPro16,2 等，等价于 CIDER_PLATFORM_PROFILE）
  --battery          生成含 AppleSmartBattery/IOPMPowerSource 的 Intel 电池 registry（等价于 CIDER_BATTERY=1）
  --dry-run          仅打印将要执行的动作，不实际创建/编译/挂载
  -h, --help         显示本帮助信息

常用环境变量:
  CIDER_APFS_DEV           APFS 块设备（默认: /dev/nvme0n1p5）
  CIDER_FULLROOT           合并根挂载点（默认: /tmp/mnt/fullroot）
  CIDER_APFSROOT_BIN       apfsroot 输出/查找路径（默认: \$HOME/.local/bin/apfsroot）
  CIDER_APFS_FLAGS         apfsroot 挂载参数（默认: -fullroot -hide-sep-shim）
  CIDER_PORTS_BUILD_DIR    CMake 构建目录（默认: /tmp/cider-ports-build）
  CIDER_WORK_DIR           工作目录（默认: /tmp/cider-m3-ws）
  CIDER_REGISTRY_BIN       IOKit registry 输出路径（默认: /tmp/cider-m3-ws/registry-wake.bin）
  CIDER_IDROID_SEED        idroid 种子目录（默认: $WORK_DIR/idroid-seed，含 identity/platform/registry.bin/registry.version）
  CIDER_PLATFORM_PROFILE   Intel PlatformInfo 预设（default 或 MacBookPro16,2 等；等价于 --profile）
  CIDER_BATTERY            1 生成含 AppleSmartBattery/IOPMPowerSource 的 Intel registry（等价于 --battery）
  CIDER_IDROID_DNS_BIN     x86_64 idroid-dns 输出路径（默认: <repo>/build/guest-dns/idroid-dns-x86_64）
  CIDER_BUILD_TARGET       CMake 编译目标（默认: cider；all 表示全部）
  CIDER_RESTORE_BUILD      1/0 是否按需编译 cider（默认: 1）
  CIDER_RESTORE_REGISTRY   1/0 是否按需生成 registry-wake.bin 与 idroid 种子（默认: 1）
  CIDER_RESTORE_DNS_BRIDGE 1/0 是否按需编译 x86_64 idroid-dns 联网 DNS 桥（默认: 1）
  CIDER_FORCE_BUILD        1 强制重新编译 cider / idroid-dns（默认: 0，存在即跳过）
EOF
}

while (($#)); do
  case "$1" in
    --dev)
      [[ $# -ge 2 && -n "$2" ]] || { log_err "--dev 需要设备路径参数"; exit 2; }
      APFS_DEV="$2"
      shift 2
      ;;
    --dev=*)
      APFS_DEV="${1#*=}"
      [[ -n "$APFS_DEV" ]] || { log_err "--dev 需要设备路径参数"; exit 2; }
      shift
      ;;
    --no-build)
      DO_BUILD=0
      shift
      ;;
    --no-registry)
      DO_REGISTRY=0
      shift
      ;;
    --profile)
      [[ $# -ge 2 && -n "$2" ]] || { log_err "--profile 需要 Intel profile 预设参数"; exit 2; }
      PLATFORM_PROFILE="$2"
      PROFILE_EXPLICIT=1
      shift 2
      ;;
    --profile=*)
      PLATFORM_PROFILE="${1#*=}"
      [[ -n "$PLATFORM_PROFILE" ]] || { log_err "--profile 需要 Intel profile 预设参数"; exit 2; }
      PROFILE_EXPLICIT=1
      shift
      ;;
    --battery)
      ENABLE_BATTERY=1
      BATTERY_EXPLICIT=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      log_err "未知参数: $1"
      usage >&2
      exit 2
      ;;
  esac
done

# 若 go 不在默认 PATH 中，补充常见用户级安装目录（用于按需编译 apfsroot / fwprep）。
if ! command -v go >/dev/null 2>&1; then
  for go_dir in "$HOME/.local/toolchains/go/bin" "$HOME/.local/go/bin" "/usr/local/go/bin"; do
    if [[ -x "$go_dir/go" ]]; then
      export PATH="$go_dir:$PATH"
      break
    fi
  done
fi

is_mounted() {
  local mp="$1"
  if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$mp" 2>/dev/null; then
    return 0
  fi
  grep -qsF " $mp " /proc/self/mountinfo
}

is_fullroot_ready() {
  local fr="$1"
  [[ -d "$fr/System" && -e "$fr/System/Library/dyld" ]]
}

find_apfsroot_bin() {
  local cand
  for cand in \
    "$APFSROOT_BIN" \
    "$(command -v apfsroot 2>/dev/null || true)" \
    "$REPO_ROOT/build/host/apfsroot" \
    "$REPO_ROOT/tools/fwprep/apfsroot/apfsroot"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

find_fwprep_bin() {
  local cand
  for cand in \
    "${CIDER_FWPREP_BIN:-}" \
    "$REPO_ROOT/build/host/fwprep" \
    "$REPO_ROOT/build/m2-ports-clang/host/fwprep" \
    "$REPO_ROOT/build/m2-ports-gcc/host/fwprep"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

find_existing_panel() {
  local p
  for p in \
    "$REPO_ROOT/build/m2-ports-clang/host/linux/panel/cider-panel-wayland" \
    "$REPO_ROOT/build/m2-ports-gcc/host/linux/panel/cider-panel-wayland" \
    "$REPO_ROOT/build/ports/host/linux/panel/cider-panel-wayland" \
    "$BUILD_DIR/host/linux/panel/cider-panel-wayland"; do
    if [[ -x "$p" ]]; then
      echo "$p"
      return 0
    fi
  done
  if [[ -d "$REPO_ROOT/build" ]]; then
    p="$(find "$REPO_ROOT/build" -maxdepth 6 -type f -name 'cider-panel-wayland' -executable -print -quit 2>/dev/null || true)"
    if [[ -n "$p" && -x "$p" ]]; then
      echo "$p"
      return 0
    fi
  fi
  return 1
}

# ---------------------------------------------------------------------------
# 步骤 1：检查 APFS 块设备
# ---------------------------------------------------------------------------
log_step "步骤 1/6：检查 APFS 块设备"
if [[ ! -e "$APFS_DEV" ]]; then
  log_err "找不到 APFS 块设备: $APFS_DEV（可通过 CIDER_APFS_DEV=/dev/sdX 或 --dev 覆盖）"
  exit 1
fi
if [[ -b "$APFS_DEV" && ! -r "$APFS_DEV" ]]; then
  log_err "当前用户无权读取 APFS 块设备: $APFS_DEV"
  exit 1
fi
log_done "APFS 块设备可用: $APFS_DEV"

# ---------------------------------------------------------------------------
# 步骤 2：按需准备并挂载 apfsroot 到 /tmp/mnt/fullroot
# ---------------------------------------------------------------------------
log_step "步骤 2/6：检查并挂载 apfsroot -> $FULLROOT"
APFS_BIN=""
APFS_PID_STATUS="未挂载"
if is_mounted "$FULLROOT" && is_fullroot_ready "$FULLROOT"; then
  log_skip "fullroot 已挂载且合并根就绪: $FULLROOT"
  APFS_BIN="$(find_apfsroot_bin || true)"
  APFS_PID_STATUS="已运行"
else
  if [[ ! -e /dev/fuse ]]; then
    log_err "缺少 /dev/fuse，无法挂载 apfsroot"
    exit 1
  fi

  if ! APFS_BIN="$(find_apfsroot_bin)"; then
    if ! command -v go >/dev/null 2>&1; then
      log_err "未找到 apfsroot 且未检测到 Go 工具链，无法按需编译（可通过 CIDER_APFSROOT_BIN 指定已有二进制）"
      exit 1
    fi
    if [[ ! -x "$REPO_ROOT/tools/fwprep/with-apfs.sh" ]]; then
      log_err "缺少前缀编译脚本: $REPO_ROOT/tools/fwprep/with-apfs.sh"
      exit 1
    fi

    # 优先输出到持久目录（默认 $HOME/.local/bin/apfsroot），避免重启后再次丢失。
    build_out="$REPO_ROOT/build/host/apfsroot"
    apfs_dir="$(dirname "$APFSROOT_BIN")"
    if [[ -d "$apfs_dir" && -w "$apfs_dir" ]]; then
      build_out="$APFSROOT_BIN"
    elif mkdir -p "$apfs_dir" 2>/dev/null && [[ -w "$apfs_dir" ]]; then
      build_out="$APFSROOT_BIN"
    fi
    mkdir -p "$(dirname "$build_out")"

    if [[ "$DRY_RUN" == "1" ]]; then
      echo "[dry-run] 将编译 apfsroot: (cd $REPO_ROOT/tools/fwprep && ./with-apfs.sh build -o $build_out ./apfsroot)"
      APFS_BIN="$build_out"
    else
      (cd "$REPO_ROOT/tools/fwprep" && ./with-apfs.sh build -o "$build_out" ./apfsroot)
      chmod +x "$build_out"
      APFS_BIN="$build_out"
      log_done "apfsroot 编译完成: $APFS_BIN"
    fi
  else
    log_skip "已找到 apfsroot 可执行文件: $APFS_BIN"
  fi

  read -r -a apfs_flags_arr <<<"$APFS_FLAGS" || true
  apfs_log="${TMPDIR:-/tmp}/cider-apfsroot.log"
  apfs_pid_file="${TMPDIR:-/tmp}/cider-apfsroot.pid"

  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] 将挂载: $APFS_BIN ${apfs_flags_arr[*]} -dev $APFS_DEV -mnt $FULLROOT"
    APFS_PID_STATUS="dry-run"
  else
    mkdir -p "$(dirname "$FULLROOT")" "$FULLROOT"
    nohup "$APFS_BIN" "${apfs_flags_arr[@]}" -dev "$APFS_DEV" -mnt "$FULLROOT" \
      >"$apfs_log" 2>&1 </dev/null &
    mount_pid=$!
    echo "$mount_pid" >"$apfs_pid_file"
    disown "$mount_pid" 2>/dev/null || true

    ready=0
    for ((i = 1; i <= 60; i++)); do
      if is_mounted "$FULLROOT" && is_fullroot_ready "$FULLROOT"; then
        ready=1
        break
      fi
      if ! kill -0 "$mount_pid" 2>/dev/null; then
        log_err "apfsroot 进程提前退出，日志如下 ($apfs_log):"
        tail -n 30 "$apfs_log" >&2 || true
        exit 1
      fi
      sleep 0.5
    done
    if [[ "$ready" != "1" ]]; then
      log_err "等待 apfsroot 挂载超时（30s），日志如下 ($apfs_log):"
      tail -n 30 "$apfs_log" >&2 || true
      exit 1
    fi
    APFS_PID_STATUS="pid=$mount_pid"
    log_done "apfsroot 已挂载并就绪: $FULLROOT ($APFS_PID_STATUS)"
  fi
fi

# ---------------------------------------------------------------------------
# 步骤 3：检查并配置 /tmp/cider-ports-build（CMake + Ninja + Clang）
# ---------------------------------------------------------------------------
log_step "步骤 3/6：检查并配置 ports 构建目录 ($BUILD_DIR)"
for tool in cmake ninja; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    log_err "缺少构建工具: $tool（请安装 cmake 与 ninja-build）"
    exit 1
  fi
done
if ! command -v "$CC_BIN" >/dev/null 2>&1; then
  log_err "缺少编译器: $CC_BIN（请安装 clang 或通过 CIDER_C_COMPILER 指定）"
  exit 1
fi
if ! command -v "$CXX_BIN" >/dev/null 2>&1; then
  log_err "缺少编译器: $CXX_BIN（请安装 clang++ 或通过 CIDER_CXX_COMPILER 指定）"
  exit 1
fi

cmake_cache="$BUILD_DIR/CMakeCache.txt"
build_ninja="$BUILD_DIR/build.ninja"
cider_bin="$BUILD_DIR/upstream/cider"
ports_need_configure=1

if [[ -f "$cmake_cache" && -f "$build_ninja" ]]; then
  cache_gen="$(sed -n 's/^CMAKE_GENERATOR:INTERNAL=//p' "$cmake_cache" | head -n 1 || true)"
  cache_cxx="$(sed -n 's/^CMAKE_CXX_COMPILER:[^=]*=//p' "$cmake_cache" | head -n 1 || true)"
  cache_type="$(sed -n 's/^CMAKE_BUILD_TYPE:[^=]*=//p' "$cmake_cache" | head -n 1 || true)"
  cache_home="$(sed -n 's/^CMAKE_HOME_DIRECTORY:INTERNAL=//p' "$cmake_cache" | head -n 1 || true)"
  expected_ports="$(cd "$REPO_ROOT/ports" && pwd -P)"
  current_home=""
  if [[ -n "$cache_home" && -d "$cache_home" ]]; then
    current_home="$(cd "$cache_home" && pwd -P)"
  fi
  if [[ "$cache_gen" == "Ninja" && "$cache_cxx" == *clang* && "$cache_type" == "$BUILD_TYPE" && "$current_home" == "$expected_ports" ]]; then
    ports_need_configure=0
  fi
fi

if [[ "$ports_need_configure" == "0" ]]; then
  log_skip "CMake 已使用 Ninja + Clang 配置完成: $BUILD_DIR"
else
  if [[ -f "$cmake_cache" ]]; then
    cache_gen="$(sed -n 's/^CMAKE_GENERATOR:INTERNAL=//p' "$cmake_cache" | head -n 1 || true)"
    if [[ -n "$cache_gen" && "$cache_gen" != "Ninja" ]]; then
      log_err "现有构建目录生成器为 $cache_gen，与 Ninja 不匹配；请先移除或更换 CIDER_PORTS_BUILD_DIR: $BUILD_DIR"
      exit 1
    fi
  fi
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] 将配置 CMake: cmake -S $REPO_ROOT/ports -B $BUILD_DIR -G Ninja -DCMAKE_BUILD_TYPE=$BUILD_TYPE -DCMAKE_CXX_COMPILER=$CXX_BIN -DCMAKE_ASM_COMPILER=$CC_BIN"
  else
    mkdir -p "$BUILD_DIR"
    cmake -S "$REPO_ROOT/ports" -B "$BUILD_DIR" -G Ninja \
      -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
      -DCMAKE_CXX_COMPILER="$CXX_BIN" \
      -DCMAKE_ASM_COMPILER="$CC_BIN"
    log_done "CMake 配置完成（Ninja + Clang, $BUILD_TYPE）: $BUILD_DIR"
  fi
fi

if [[ "$FORCE_BUILD" != "1" && "$ports_need_configure" == "0" && -x "$cider_bin" ]]; then
  log_skip "cider 二进制已存在: $cider_bin"
elif [[ "$DO_BUILD" != "1" ]]; then
  log_skip "已禁用自动编译（--no-build / CIDER_RESTORE_BUILD=0）"
elif [[ "$DRY_RUN" == "1" ]]; then
  if [[ "$BUILD_TARGET" == "all" || -z "$BUILD_TARGET" ]]; then
    echo "[dry-run] 将编译全部目标: cmake --build $BUILD_DIR -j $(nproc 2>/dev/null || echo 2)"
  else
    echo "[dry-run] 将编译目标 $BUILD_TARGET: cmake --build $BUILD_DIR --target $BUILD_TARGET -j $(nproc 2>/dev/null || echo 2)"
  fi
else
  jobs="$(nproc 2>/dev/null || echo 2)"
  if [[ "$BUILD_TARGET" == "all" || -z "$BUILD_TARGET" ]]; then
    cmake --build "$BUILD_DIR" -j "$jobs"
  else
    cmake --build "$BUILD_DIR" --target "$BUILD_TARGET" -j "$jobs"
  fi
  if [[ ! -x "$cider_bin" ]]; then
    log_err "构建结束但未找到可执行文件: $cider_bin"
    exit 1
  fi
  log_done "已完成编译: $cider_bin"
fi

# ---------------------------------------------------------------------------
# 步骤 4：按需生成 /tmp/cider-m3-ws/registry-wake.bin 与持久化 idroid 种子
# ---------------------------------------------------------------------------
log_step "步骤 4/6：检查 IOKit registry 镜像 ($REGISTRY_BIN) 与 idroid 种子 ($IDROID_SEED_DIR)"
if [[ "$DO_REGISTRY" != "1" ]]; then
  log_skip "已禁用 registry 生成（--no-registry / CIDER_RESTORE_REGISTRY=0）"
else
  need_registry=0
  need_seed=0
  if [[ "$PROFILE_EXPLICIT" == "1" || "$BATTERY_EXPLICIT" == "1" ]]; then
    need_registry=1
    need_seed=1
  fi
  if [[ ! -s "$REGISTRY_BIN" ]]; then
    need_registry=1
  fi
  for seed_file in identity registry.bin registry.version; do
    if [[ ! -s "$IDROID_SEED_DIR/$seed_file" ]]; then
      need_seed=1
      break
    fi
  done

  if [[ "$need_registry" == "0" && "$need_seed" == "0" ]]; then
    reg_size="$(stat -c%s "$REGISTRY_BIN" 2>/dev/null || wc -c <"$REGISTRY_BIN")"
    log_skip "registry 镜像与 idroid 种子已存在: $REGISTRY_BIN (${reg_size} 字节), $IDROID_SEED_DIR"
  elif [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] 将经 fwprep prepare-session 生成 $REGISTRY_BIN 与 $IDROID_SEED_DIR/{identity,platform,registry.bin,registry.version}"
  else
    if ! is_fullroot_ready "$FULLROOT"; then
      log_err "fullroot 未就绪，无法生成 registry: $FULLROOT"
      exit 1
    fi

    fwprep_bin=""
    if ! fwprep_bin="$(find_fwprep_bin)"; then
      if ! command -v go >/dev/null 2>&1; then
        log_err "未找到 fwprep 且未检测到 Go 工具链，无法生成 registry-wake.bin"
        exit 1
      fi
      if [[ ! -x "$REPO_ROOT/tools/fwprep/with-apfs.sh" ]]; then
        log_err "缺少前缀编译脚本: $REPO_ROOT/tools/fwprep/with-apfs.sh"
        exit 1
      fi
      fwprep_bin="$REPO_ROOT/build/host/fwprep"
      mkdir -p "$(dirname "$fwprep_bin")"
      (cd "$REPO_ROOT/tools/fwprep" && ./with-apfs.sh build -o "$fwprep_bin" .)
      chmod +x "$fwprep_bin"
      log_done "fwprep 编译完成: $fwprep_bin"
    fi

    # 构造最小临时私有 session 目录，仅符号链接指向只读原盘的版本与内核信息，
    # 由 fwprep prepare-session 产出与正式会话一致的 Intel registry.bin 与 identity/registry.version（不写原盘）。
    TMP_SESS="$(mktemp -d "${TMPDIR:-/tmp}/cider-restore-sess-XXXXXX")"
    chmod 0700 "$TMP_SESS"
    mkdir -p \
      "$TMP_SESS/root/System/Library/CoreServices" \
      "$TMP_SESS/root/System/Library/Kernels"
    if [[ -f "$FULLROOT/System/Library/CoreServices/SystemVersion.plist" ]]; then
      ln -s "$FULLROOT/System/Library/CoreServices/SystemVersion.plist" \
        "$TMP_SESS/root/System/Library/CoreServices/SystemVersion.plist"
    fi
    if [[ -f "$FULLROOT/System/Library/Kernels/kernel" ]]; then
      ln -s "$FULLROOT/System/Library/Kernels/kernel" \
        "$TMP_SESS/root/System/Library/Kernels/kernel"
    fi

    fwprep_args=(prepare-session -root "$FULLROOT" -session-dir "$TMP_SESS")
    if [[ -n "$PLATFORM_PROFILE" ]]; then
      fwprep_args+=(-platform-preset "$PLATFORM_PROFILE")
    fi
    if [[ "$ENABLE_BATTERY" == "1" ]]; then
      fwprep_args+=(-battery)
    fi
    "$fwprep_bin" "${fwprep_args[@]}" >/dev/null
    idroid_src="$TMP_SESS/root/System/Library/Caches/idroid"
    reg_src="$idroid_src/registry.bin"
    if [[ ! -s "$reg_src" || ! -s "$idroid_src/identity" || ! -s "$idroid_src/platform" ]]; then
      log_err "fwprep prepare-session 未产出有效的 identity/platform/registry.bin"
      exit 1
    fi

    install_artifact() {
      local src="$1" dst="$2"
      if [[ -s "$dst" ]] && cmp -s "$src" "$dst"; then
        return 1
      fi
      cp -f "$src" "$dst.tmp.$$"
      chmod 0644 "$dst.tmp.$$"
      mv -f "$dst.tmp.$$" "$dst"
      return 0
    }

    if [[ "$need_registry" == "1" ]]; then
      mkdir -p "$(dirname "$REGISTRY_BIN")"
      install_artifact "$reg_src" "$REGISTRY_BIN" || true
      reg_size="$(stat -c%s "$REGISTRY_BIN" 2>/dev/null || wc -c <"$REGISTRY_BIN")"
      log_done "已生成 IOKit registry: $REGISTRY_BIN (${reg_size} 字节)"
    else
      reg_size="$(stat -c%s "$REGISTRY_BIN" 2>/dev/null || wc -c <"$REGISTRY_BIN")"
      log_skip "registry 镜像已存在: $REGISTRY_BIN (${reg_size} 字节)"
    fi

    mkdir -p "$IDROID_SEED_DIR"
    for seed_file in identity platform registry.bin registry.version; do
      if [[ -s "$idroid_src/$seed_file" ]]; then
        install_artifact "$idroid_src/$seed_file" "$IDROID_SEED_DIR/$seed_file" || true
      fi
    done
    if [[ -s "$IDROID_SEED_DIR/identity" && -s "$IDROID_SEED_DIR/platform" ]]; then
      log_done "已持久化 idroid 种子: $IDROID_SEED_DIR (identity/platform/registry.bin/registry.version)"
    elif [[ -s "$IDROID_SEED_DIR/identity" ]]; then
      log_warn "idroid 种子缺少 platform 文件: $IDROID_SEED_DIR"
    else
      log_warn "idroid 种子缺少 identity 文件: $IDROID_SEED_DIR"
    fi

    rm -rf -- "$TMP_SESS"
    TMP_SESS=""
  fi
fi

# ---------------------------------------------------------------------------
# 步骤 5：按需编译 x86_64 idroid-dns 联网 DNS 桥
# ---------------------------------------------------------------------------
log_step "步骤 5/6：检查 x86_64 idroid-dns 联网 DNS 桥 ($IDROID_DNS_BIN)"
dns_bridge_status="未找到"
if [[ "$DO_DNS_BRIDGE" != "1" ]]; then
  log_skip "已禁用 DNS 桥构建（CIDER_RESTORE_DNS_BRIDGE=0）"
elif [[ -x "$IDROID_DNS_BIN" && "$FORCE_BUILD" != "1" ]]; then
  log_skip "x86_64 idroid-dns 已存在: $IDROID_DNS_BIN"
  dns_bridge_status="已就绪"
elif [[ "$DRY_RUN" == "1" ]]; then
  echo "[dry-run] 将编译 x86_64 idroid-dns: $SCRIPT_DIR/build-idroid-dns-x86_64.sh --force -o $IDROID_DNS_BIN"
  dns_bridge_status="dry-run"
elif [[ -x "$SCRIPT_DIR/build-idroid-dns-x86_64.sh" ]]; then
  if "$SCRIPT_DIR/build-idroid-dns-x86_64.sh" --force -o "$IDROID_DNS_BIN"; then
    log_done "x86_64 idroid-dns 编译完成: $IDROID_DNS_BIN"
    dns_bridge_status="已就绪"
  else
    log_warn "x86_64 idroid-dns 编译失败；默认离线模式不受影响，--net 模式将自动按需重试或报错"
  fi
else
  log_warn "缺少编译脚本: $SCRIPT_DIR/build-idroid-dns-x86_64.sh"
fi

# ---------------------------------------------------------------------------
# 步骤 6：检查可选 Wayland 面板与运行时工具
# ---------------------------------------------------------------------------
log_step "步骤 6/6：检查 Wayland 面板与运行时依赖"
# run-macos-desktop.sh and the launcher infer the panel from the ports build.
# Keep the legacy workspace link too, but never require an old checkout's panel.
if [[ "$DO_BUILD" == 1 && ! -x "$BUILD_DIR/host/linux/panel/cider-panel-wayland" ]]; then
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "[dry-run] 将编译 Wayland 面板: cmake --build $BUILD_DIR --target cider-panel-wayland"
  elif ! cmake --build "$BUILD_DIR" --target cider-panel-wayland; then
    log_warn "无法编译 Wayland 面板，请检查 Wayland 和 xkbcommon 开发包"
  fi
fi
panel_status="未找到"
if [[ -x "$PANEL_BIN" ]]; then
  log_skip "Wayland 面板已存在: $PANEL_BIN"
  panel_status="已就绪"
else
  src_panel=""
  if src_panel="$(find_existing_panel)"; then
    if [[ "$DRY_RUN" == "1" ]]; then
      echo "[dry-run] 将复用已有面板: ln -sfn $src_panel $PANEL_BIN"
      panel_status="dry-run: 复用 $src_panel"
    else
      mkdir -p "$(dirname "$PANEL_BIN")"
      ln -sfn "$src_panel" "$PANEL_BIN"
      panel_status="已复用 ($src_panel)"
      log_done "已复用已有 Wayland 面板: $PANEL_BIN -> $src_panel"
    fi
  else
    log_warn "未找到预先编译的 Wayland 面板；可使用 CIDER_HEADLESS=1，或编译 --target cider-panel-wayland"
  fi
fi

for cmd in bwrap python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    log_warn "缺少运行依赖命令: $cmd"
  fi
done

# ---------------------------------------------------------------------------
# 汇总与下一步启动命令
# ---------------------------------------------------------------------------
echo
echo "============================================================"
echo "Cider 开发环境恢复汇总"
echo "============================================================"
echo "  APFS 设备:     $APFS_DEV"
echo "  fullroot:      $FULLROOT"
echo "  apfsroot:      ${APFS_BIN:-（见上）} ($APFS_PID_STATUS)"
echo "  ports 构建:    $BUILD_DIR (Ninja + Clang, $BUILD_TYPE)"
if [[ -x "$cider_bin" ]]; then
  echo "  cider 二进制:  $cider_bin (可执行)"
else
  echo "  cider 二进制:  $cider_bin (尚未生成)"
fi
if [[ -s "$REGISTRY_BIN" ]]; then
  echo "  registry 镜像: $REGISTRY_BIN (已就绪)"
else
  echo "  registry 镜像: $REGISTRY_BIN (缺失)"
fi
if [[ -s "$IDROID_SEED_DIR/identity" && -s "$IDROID_SEED_DIR/platform" ]]; then
  echo "  idroid 种子:   $IDROID_SEED_DIR (已就绪, identity/platform/registry.bin)"
elif [[ -s "$IDROID_SEED_DIR/identity" ]]; then
  echo "  idroid 种子:   $IDROID_SEED_DIR (旧种子: identity/registry.bin，无 platform)"
else
  echo "  idroid 种子:   $IDROID_SEED_DIR (缺失)"
fi
if [[ -n "$PLATFORM_PROFILE" || "$ENABLE_BATTERY" == "1" ]]; then
  echo "  Intel profile: ${PLATFORM_PROFILE:-default}$([[ "$ENABLE_BATTERY" == "1" ]] && echo ' + battery registry' || true)"
fi
echo "  联网 DNS 桥:   $IDROID_DNS_BIN ($dns_bridge_status)"
echo "  Wayland 面板:  $PANEL_BIN ($panel_status)"
if [[ -r /proc/sys/net/ipv4/ping_group_range ]]; then
  echo "  ICMP ping 范围: $(cat /proc/sys/net/ipv4/ping_group_range 2>/dev/null || echo unknown)"
fi
if [[ "$DRY_RUN" == "1" ]]; then
  echo "  模式:          dry-run（未执行任何实际变更）"
fi
echo
echo "下一步启动命令："
echo "  # 默认离线隔离桌面会话"
echo "  \"$SCRIPT_DIR/run-macos-desktop.sh\""
if [[ -s "$IDROID_SEED_DIR/identity" && -s "$IDROID_SEED_DIR/platform" ]]; then
  echo "  # 使用本次生成的 Intel profile/registry 种子（--seed 不会被旧 registry-wake.bin 覆盖）"
  if [[ "$ENABLE_BATTERY" == "1" ]]; then
    echo "  \"$SCRIPT_DIR/run-macos-desktop.sh\" --seed \"$IDROID_SEED_DIR\" --battery"
  else
    echo "  \"$SCRIPT_DIR/run-macos-desktop.sh\" --seed \"$IDROID_SEED_DIR\""
  fi
fi
if [[ "$PROFILE_EXPLICIT" == "1" || "$BATTERY_EXPLICIT" == "1" ]]; then
  echo "  # 也可由启动脚本直接经 fwprep 生成相同 profile 的种子"
  if [[ "$ENABLE_BATTERY" == "1" ]]; then
    echo "  \"$SCRIPT_DIR/run-macos-desktop.sh\" --profile \"${PLATFORM_PROFILE:-default}\" --battery"
  else
    echo "  \"$SCRIPT_DIR/run-macos-desktop.sh\" --profile \"${PLATFORM_PROFILE:-default}\""
  fi
fi
echo "  # 可选：开启宿主机网络并同步 DNS（便于在 macOS 中使用 curl/git/brew）"
echo "  \"$SCRIPT_DIR/run-macos-desktop.sh\" --net"
if [[ -x "${BUILD_DIR}/../cider-m3-ws/gpu-linux/bin/gpu-host" || -x "$WORK_DIR/gpu-linux/bin/gpu-host" ]]; then
  echo "  # 可选：叠加硬件 GPU 加速"
  echo "  \"$SCRIPT_DIR/run-macos-desktop.sh\" --net --gpu"
fi
if [[ ! -x "$PANEL_BIN" ]]; then
  echo "  # 若暂无 Wayland 面板，可先以无头模式启动"
  echo "  CIDER_HEADLESS=1 \"$SCRIPT_DIR/run-macos-desktop.sh\""
fi
echo "提示：普通用户 ICMP ping 需宿主机 net.ipv4.ping_group_range 包含当前用户 gid（本脚本不修改 sysctl）。"
