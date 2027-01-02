#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build from an existing dual-architecture Wayland configuration.
set -euo pipefail
umask 022
cd "$(dirname "$0")/../.."
out=${1:-build/arm64e}
common=${CIDER_DCOMMON_DIR:-/usr/share/quickshell/dms/quickshell/DCommon}
notice=${CIDER_DCOMMON_LICENSE:-/usr/share/doc/dms/copyright}
[[ -f $common/Widgets/DButton.qml && -f $notice ]] || {
    echo "Set CIDER_DCOMMON_DIR and CIDER_DCOMMON_LICENSE to the matching DCommon tree and license." >&2
    exit 1
}
grep -qx CIDER_BUILD_UNROSETTA2:BOOL=ON "$out/CMakeCache.txt"
grep -qx CIDER_UNROSETTA2_BACKEND:STRING=dynarmic "$out/CMakeCache.txt"
grep -qx CIDER_PANEL_BUILD_WAYLAND:BOOL=ON "$out/CMakeCache.txt"
cmake --build "$out" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}" --target cider cider-panel-wayland cider-audio-linux
export GOFLAGS="${GOFLAGS:-} -buildvcs=false"
scripts/build-fwprep.sh host
host=$PWD/build/host
(cd tools/fwprep && ./with-apfs.sh build -trimpath -o "$host/apfsroot" ./apfsroot)

mkdir -p build/deb
stage=$(mktemp -d "$PWD/build/deb/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
chmod 755 "$stage"
app=$stage/usr/lib/cider-framework
doc=$stage/usr/share/doc/cider-framework
mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$app"/{ui,scripts,assets,libexec} "$doc"
cmake --install "$out" --strip --prefix "$app" --component CiderRuntime
install -m755 build/host/{fwprep,apfsroot} "$app/libexec/"
strip "$app"/libexec/*
install -m755 scripts/{cider-ui.sh,run-macos-desktop.sh,run-macos27-arm64e-desktop.sh,cider-battery.py} "$app/scripts/"
# Use the root selected by the launcher. Do not ship a developer's fallback path.
sed -i -e 's|^ROOT=.*CIDER_MACOS_ROOT.*|ROOT="${CIDER_MACOS_ROOT:-}"|' \
    -e '/(default \/run\/media\//d' "$app/scripts/run-macos27-arm64e-desktop.sh"
install -m755 packaging/debian/prerm "$stage/DEBIAN/prerm"
install -m644 packaging/debian/templates "$stage/DEBIAN/templates"
install -m644 ui/*.qml ui/{firmware,systems,launcher,system_facts,removal}.py ui/releases.json "$app/ui/"
install -m644 assets/cider-logo.svg "$app/assets/"
install -Dm644 assets/cider-logo.svg "$stage/usr/share/icons/hicolor/scalable/apps/cider-framework.svg"
install -Dm644 packaging/debian/cider-framework.desktop "$stage/usr/share/applications/cider-framework.desktop"
cp -RL "$common" "$app/DCommon"
chmod -R u+rwX,go+rX "$app/DCommon"
install -m644 "$notice" "$doc/DCommon.copyright"
install -m644 LICENSE "$doc/copyright"
install -m644 "$(go env GOROOT)/LICENSE" "$doc/Go.LICENSE"
install -m644 tools/fwprep/aea/LICENSE "$doc/aea.LICENSE"
# Preserve notices for the Go code linked into both installation tools.
python3 - "$doc" <<'PY'
from pathlib import Path
import subprocess
import sys

cache = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip())
for tool in ("fwprep", "apfsroot"):
    for line in subprocess.check_output(["go", "version", "-m", "build/host/" + tool], text=True).splitlines():
        parts = line.split()
        if not parts or parts[0] != "dep":
            continue
        module, version = parts[1:3]
        directory = cache / ("".join("!" + c.lower() if c.isupper() else c for c in module) + "@" + version)
        for file in directory.iterdir():
            if file.is_file() and file.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
                (Path(sys.argv[1]) / (module.replace("/", "_") + "." + file.name)).write_bytes(file.read_bytes())
PY
ln -s ../lib/cider-framework/bin/cider "$stage/usr/bin/cider"
ln -s ../lib/cider-framework/scripts/cider-ui.sh "$stage/usr/bin/cider-ui"
revision=$(sed -n 's/^revision=//p' "$app/share/cider/build.txt")
version="0.2~alpha+git$(git show -s --format=%ct HEAD).${revision//-/.}"
# Derive ABI floors from the binaries built on this distribution.
mkdir "$stage/debian"
printf 'Source: cider-framework\n\nPackage: cider-framework\nArchitecture: amd64\n' > "$stage/debian/control"
libs=$(cd "$stage" && dpkg-shlibdeps -O "$app"/bin/* "$app"/libexec/*)
unlink "$stage/debian/control"
rmdir "$stage/debian"
[[ $libs == shlibs:Depends=?* ]]
cat > "$stage/DEBIAN/control" <<CTRL
Package: cider-framework
Version: $version
Architecture: amd64
Maintainer: Cider Framework contributors <noreply@localhost>
Section: utils
Priority: optional
Installed-Size: $(du -sk "$stage/usr" | cut -f1)
Depends: bash, wget | curl, debconf (>= 0.5) | debconf-2.0, bubblewrap (>= 0.11), python3 (>= 3.11), quickshell, ca-certificates, coreutils, util-linux, ${libs#shlibs:Depends=}, libqt6svg6, qml6-module-qtquick-controls, qml6-module-qtquick-dialogs, qml6-module-qtquick-effects, qml6-module-qtquick-layouts, qml6-module-qtquick-shapes, qml6-module-qtquick-window, qml6-module-qtwayland-compositor
Recommends: fuse3
Suggests: aria2, pkexec
Description: Cider Framework desktop launcher and Linux runtime
 Native Intel and translated ARM64e guest support, a graphical system
 library, firmware preparation and host integrations. No guest OS included.
CTRL
deb="build/deb/cider-framework_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz -z3 --build "$stage" "$deb"
(cd build/deb && sha256sum "${deb##*/}" >"${deb##*/}.sha256")
