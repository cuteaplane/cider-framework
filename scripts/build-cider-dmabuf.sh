#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the unmodified linux-dmabuf client-buffer plugin from a user-supplied
# Qt Wayland source tree when the distribution leaves it out of qt6-wayland.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
install_user=0
if [[ ${1:-} == --install-user ]]; then
    install_user=1
    shift
fi
if [[ $# != 1 || ! -d $1/src/hardwareintegration/compositor/linux-dmabuf-unstable-v1 ]]; then
    echo "用法: $0 [--install-user] /path/to/qtwayland（与系统 Qt 版本匹配的源码）" >&2
    exit 2
fi
src=$(realpath -- "$1/src")
version=$(pkg-config --modversion Qt6Core)
headers=${QT6_HEADERS:-$(pkg-config --variable=includedir Qt6Core)}
tools=${QT6_LIBEXEC:-$(pkg-config --variable=libexecdir Qt6Core)}
protocol=linux-dmabuf-unstable-v1
xml=$(pkg-config --variable=pkgdatadir wayland-protocols)/unstable/linux-dmabuf/$protocol.xml
impl=$src/hardwareintegration/compositor/$protocol
plugin=$src/plugins/hardwareintegration/compositor/$protocol
out=$repo/build/cider-ui-qt/plugins/wayland-graphics-integration-server
if (( install_user )); then
    out=${XDG_DATA_HOME:-$HOME/.local/share}/cider-framework/qt-plugins/wayland-graphics-integration-server
    [[ $out == /* && $out != *:* ]] || { echo "XDG_DATA_HOME 必须是不含冒号的绝对路径" >&2; exit 2; }
fi
mkdir -p "$out"
tmp=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"

wayland-scanner server-header "$xml" "wayland-$protocol-server-protocol.h"
wayland-scanner private-code "$xml" protocol.c
"$tools/qtwaylandscanner" server-header "$xml" > "qwayland-server-$protocol.h"
"$tools/qtwaylandscanner" server-code "$xml" > "qwayland-server-$protocol.cpp"
includes=(-I. -I"$headers" -I"$impl" -I"$plugin" -I"$(pkg-config --variable=includedir libdrm)/libdrm")
for module in Core Gui OpenGL Quick Qml WaylandCompositor; do
    dir=$headers/Qt$module
    includes+=(-I"$dir" -I"$dir/$version" -I"$dir/$version/Qt$module")
done
"$tools/moc" "${includes[@]}" "$plugin/main.cpp" -o main.moc
"${CC:-cc}" -fPIC -c protocol.c
"${CXX:-c++}" -std=c++20 -O2 -shared -fPIC -Wl,-z,defs "${includes[@]}" \
    "$plugin/main.cpp" "$impl/linuxdmabuf.cpp" "$impl/linuxdmabufclientbufferintegration.cpp" \
    "qwayland-server-$protocol.cpp" protocol.o -lwayland-server -lEGL -lGL \
    -l:libQt6WaylandCompositor.so.6 -l:libQt6OpenGL.so.6 -l:libQt6Gui.so.6 -l:libQt6Core.so.6 \
    -o plugin.so
mv plugin.so "$out/libqt-wayland-compositor-$protocol.so"
echo "已构建 Qt $version Wayland 插件：$out/libqt-wayland-compositor-$protocol.so"
