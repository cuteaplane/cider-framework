#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

unset CIDER_UI_START_DESKTOP CIDER_UI_OLD_DEFAULT CIDER_UI_PAGE
case "$#:${1:-}" in
    0:) ;;
    1:--desktop) export CIDER_UI_START_DESKTOP=1 ;;
    1:--install) export CIDER_UI_PAGE=systems ;;
    1:--devices) export CIDER_UI_PAGE=devices ;;
    *) echo "用法: $0 [--desktop|--install|--devices]" >&2; exit 2 ;;
esac

repo=$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/.." && pwd -P)
dcommon=${CIDER_DCOMMON_DIR:-}
if [[ -z $dcommon ]]; then
    for dcommon in "$repo/DCommon" /usr/share/quickshell/dms/quickshell/DCommon \
                   "${DMS_SHELL_DIR:-/usr/share/dms}/DCommon" "$repo/build/DCommon"; do
        [[ ! -r "$dcommon/Widgets/DButton.qml" ]] || break
    done
fi
if [[ -x "$repo/libexec/fwprep" ]]; then
    export CIDER_FWPREP_BIN="$repo/libexec/fwprep"
    export CIDER_BIN="${CIDER_BIN:-$repo/bin/cider}"
elif [[ -x "$repo/build/host/fwprep" ]]; then
    export CIDER_FWPREP_BIN="${CIDER_FWPREP_BIN:-$repo/build/host/fwprep}"
fi
for tool in qs python3; do
    command -v "$tool" >/dev/null || { echo "Cider UI: 请先安装 $tool" >&2; exit 1; }
done
if [[ ! -r "$dcommon/Widgets/DButton.qml" || ! -r "$dcommon/Common/Style.qml" ]]; then
    echo 'Cider UI: 请将 CIDER_DCOMMON_DIR 指向 dux-qml-common 的 DCommon 目录。' >&2
    exit 1
fi

# Quickshell resolves qs.DCommon relative to the shell, not QML_IMPORT_PATH.
# Keep the installed module and its assets together, without modifying the checkout.
shell=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/cider-ui.XXXXXXXX")
trap 'rm -rf -- "$shell"' EXIT
ln -s -- "$(realpath -- "$dcommon")" "$shell/DCommon"
ln -s -- "$repo/assets/cider-logo.svg" "$shell/cider-logo.svg"
cp -- "$repo"/ui/*.qml "$shell/"
export CIDER_UI_REPO="$repo"
config=${CIDER_UI_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/cider-framework/launcher.json}
# An explicit old profile is an import source, never a JSON write target.
if [[ $config == *.ini ]]; then config=${config%.ini}.json; fi
export CIDER_UI_CONFIG="$config"
unset CIDER_UI_IMPORT
if [[ ! -e $config && $config == *.json && -f ${config%.json}.ini ]]; then
    export CIDER_UI_IMPORT="${config%.json}.ini"
fi
config_dir=$(dirname -- "$CIDER_UI_CONFIG")
if [[ $CIDER_UI_CONFIG != /* ]] || ! mkdir -p -m 700 -- "$config_dir" ||
    [[ ! -w $config_dir || ( -e $CIDER_UI_CONFIG && ( ! -f $CIDER_UI_CONFIG || ! -w $CIDER_UI_CONFIG ) ) ]]; then
    printf 'Cider UI: 配置文件需要可写的绝对路径: %s\n' "$CIDER_UI_CONFIG" >&2
    exit 1
fi
# Match restore-dev-env.sh and run-macos-desktop.sh, but also support a
# standalone CMake build. Never substitute a user-specified runner.
build=${CIDER_PORTS_BUILD_DIR:-/tmp/cider-ports-build}
if [[ -z ${CIDER_PORTS_BUILD_DIR:-} ]]; then
    if [[ -x $repo/build/arm64e/upstream/cider ]]; then
        build=$repo/build/arm64e
    elif [[ -x $repo/build/linux/upstream/cider ]]; then
        build=$repo/build/linux
    elif [[ ! -x $build/upstream/cider && -x $repo/build/ports/upstream/cider ]]; then
        build=$repo/build/ports
    fi
fi
export CIDER_BIN="${CIDER_BIN:-$build/upstream/cider}"
if [[ ! -x $repo/build/ports/upstream/cider ]]; then
    export CIDER_UI_OLD_DEFAULT="$repo/build/ports/upstream/cider"
fi
# An unprivileged, locally extracted Qt Wayland Compositor package is also
# usable on hosts without the system QML module. Use the same ABI as qs.
qtlib=$repo/build/cider-ui-qt/usr/lib/x86_64-linux-gnu
if [[ -d $qtlib/qt6/qml/QtWayland/Compositor ]]; then
    export QML_IMPORT_PATH="$qtlib/qt6/qml${QML_IMPORT_PATH:+:$QML_IMPORT_PATH}"
    export LD_LIBRARY_PATH="$qtlib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
# The nested Vulkan presenter needs linux-dmabuf, not Qt's default
# wayland-egl integration. Shared-memory panel clients work with either.
plugins=$repo/build/cider-ui-qt/plugins
data_home=${XDG_DATA_HOME:-${HOME:+$HOME/.local/share}}
user_plugins=$data_home/cider-framework/qt-plugins
dmabuf=wayland-graphics-integration-server/libqt-wayland-compositor-linux-dmabuf-unstable-v1.so
if [[ -f $plugins/$dmabuf ]]; then
    export QT_PLUGIN_PATH="$plugins${QT_PLUGIN_PATH:+:$QT_PLUGIN_PATH}"
elif [[ $data_home == /* && $data_home != *:* && -f $user_plugins/$dmabuf ]]; then
    export QT_PLUGIN_PATH="${QT_PLUGIN_PATH:+$QT_PLUGIN_PATH:}$user_plugins"
fi
export QT_WAYLAND_HARDWARE_INTEGRATION="${QT_WAYLAND_HARDWARE_INTEGRATION:-linux-dmabuf-unstable-v1}"
# A nested compositor imports EGLImages directly. Mesa no longer exposes
# the legacy EGL_WL_bind_wayland_display extension on all drivers.
export QT_WAYLAND_IGNORE_BIND_DISPLAY="${QT_WAYLAND_IGNORE_BIND_DISPLAY:-1}"
export CIDER_UI_DISPLAY="$shell/display"
qs -p "$shell"
