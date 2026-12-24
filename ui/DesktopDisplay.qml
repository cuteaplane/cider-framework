// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtWayland.Compositor
import QtWayland.Compositor.XdgShell
import Quickshell

// The panel or Vulkan presenter is the sole client of this private display.
// Keep its buffer at guest resolution; Qt maps input back through the same
// transform used to fit the image. No screenshot or polling loop is involved.
WaylandCompositor {
    id: display
    required property var session
    required property var launcher
    property var clientWindow: null
    socketName: Quickshell.env("CIDER_UI_DISPLAY")

    // gpu-host may start its command socket even when Vulkan could not
    // create a presenter. Don't leave an invisible guest running indefinitely.
    Timer {
        interval: 30000
        running: display.session.running && !display.clientWindow && display.session.config.graphics === "direct"
        onTriggered: {
            display.session.log("GPU 直出未创建窗口。请检查 Qt Wayland 的 linux-dmabuf-unstable-v1 插件和显卡驱动，或改用 GPU 加速面板。", "failure");
            display.session.stop();
        }
    }

    XdgShell {
        onToplevelCreated: (toplevel, xdgSurface) => {
            display.clientWindow = toplevel;
            image.surface = xdgSurface.surface;
            toplevel.sendFullscreen(frame.frameSize);
        }
    }

    WaylandOutput {
        id: desktopOutput
        sizeFollowsWindow: true
        scaleFactor: display.session.guestScale
        window: DesktopFrame {
            id: frame
            launcher: display.launcher
            session: display.session
            hasFrame: !!image.surface?.hasContent
            fpsText: display.clientWindow?.title?.match(/\b\d+(?:\.\d+)? fps\b/)?.[0] || ""
            onHasFrameChanged: if (hasFrame) image.takeFocus()
            onActiveChanged: if (active && hasFrame) image.takeFocus()

            WaylandQuickItem {
                id: image
                parent: frame.viewport
                output: desktopOutput
                anchors.centerIn: parent
                scale: width && height ? Math.min(parent.width / width, parent.height / height) : 1
                visible: frame.hasFrame
                focusOnClick: true
                onSurfaceDestroyed: {
                    display.clientWindow = null;
                    if (display.session.running && !display.session.stopping)
                        display.session.log("桌面显示连接已断开", "err");
                }
                // WindowServer draws the pointer in the guest framebuffer.
                HoverHandler { cursorShape: Qt.BlankCursor }
            }
        }
    }
}
