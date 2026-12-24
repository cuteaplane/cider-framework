// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import qs.DCommon.Common
import qs.DCommon.Widgets

ApplicationWindow {
    id: window

    required property var session
    required property var launcher
    property string fpsText: ""
    property bool hasFrame: false
    readonly property alias viewport: screenArea

    readonly property bool fullscreen: visibility === Window.FullScreen
    readonly property bool maximized: visibility === Window.Maximized
    readonly property real headerHeight: 52
    readonly property string displayTitle: session.config.windowTitle || "Cider macOS Desktop"
    readonly property string resolutionText: session.config.resolution
    readonly property string displayText: {
        const d = session.display || {};
        const logical = d.logicalWidth && d.logicalHeight
            ? d.logicalWidth + " × " + d.logicalHeight : resolutionText.replace("x", " × ");
        return d.scale > 1 ? logical + " · " + d.scale + "× HiDPI" : logical;
    }
    readonly property string graphicsName: ({
        panel: "Wayland 面板",
        gpu: "GPU 加速",
        direct: "GPU 直出"
    })[session.config.graphics]
    readonly property size frameSize: {
        const dimensions = resolutionText.split("x").map(Number);
        return Qt.size(dimensions[0], dimensions[1]);
    }
    // The configured resolution is the guest desktop's logical size. The
    // guest framebuffer is backed at the host scale, and the window is sized
    // in physical pixels so the image maps 1:1 instead of being stretched.
    readonly property real hostDpr: Screen.devicePixelRatio > 0 ? Screen.devicePixelRatio : 1
    readonly property size backingSize: Qt.size(Math.round(frameSize.width * session.guestScale),
                                                Math.round(frameSize.height * session.guestScale))
    readonly property real initialScale: {
        const availableWidth = Screen.desktopAvailableWidth * hostDpr;
        const availableHeight = Screen.desktopAvailableHeight * hostDpr;
        const headerPixels = headerHeight * hostDpr;
        return Math.min(1, availableWidth * 0.88 / backingSize.width,
                        Math.max(0.1, availableHeight * 0.88 - headerPixels) / backingSize.height);
    }
    readonly property string loadingStatus: session.stopping ? "正在停止 Cider 桌面"
        : session.running ? "正在启动 macOS 桌面" : "正在准备 macOS 桌面"

    property bool fullscreenReveal: false
    property bool wasMaximized: false

    title: displayTitle
    visible: true
    width: Math.round(backingSize.width * initialScale / hostDpr)
    height: Math.round(backingSize.height * initialScale / hostDpr) + headerHeight
    minimumWidth: Math.min(720, Math.round(backingSize.width / hostDpr))
    minimumHeight: Math.min(480, Math.round(backingSize.height / hostDpr) + headerHeight)
    flags: Qt.Window | Qt.FramelessWindowHint | Qt.WindowMinMaxButtonsHint | Qt.WindowCloseButtonHint
    color: Style.surface

    function toggleFullscreen() {
        if (fullscreen) {
            fullscreenReveal = false;
            hideTimer.stop();
            if (wasMaximized)
                window.showMaximized();
            else
                window.showNormal();
        } else {
            wasMaximized = maximized;
            fullscreenReveal = false;
            window.showFullScreen();
        }
    }

    function tryToggleMaximize() {
        if (fullscreen) {
            toggleFullscreen();
            return;
        }
        if (maximized)
            window.showNormal();
        else
            window.showMaximized();
    }

    function openDebug() {
        session.debug();
        launcher.show();
        launcher.raise();
        launcher.requestActivate();
    }

    onClosing: event => {
        if (session.running || session.stopping) {
            event.accepted = false;
            if (session.running && !session.stopping)
                confirmStop.open();
        }
    }

    onVisibilityChanged: {
        fullscreenReveal = false;
        if (hideTimer)
            hideTimer.stop();
    }

    Shortcut {
        sequences: ["Ctrl+Alt+F"]
        context: Qt.WindowShortcut
        autoRepeat: false
        onActivated: window.toggleFullscreen()
    }

    // Black guest surface viewport. Parent reparents the Wayland surface item here.
    Rectangle {
        id: screenArea
        color: "black"
        clip: true
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.top: parent.top
        anchors.topMargin: window.fullscreen ? 0 : window.headerHeight
    }

    Rectangle {
        id: loadingOverlay
        anchors.fill: screenArea
        visible: !window.hasFrame
        z: 10
        color: Style.surface
        gradient: Gradient {
            GradientStop { position: 0; color: Style.surfaceContainerLow }
            GradientStop { position: 1; color: Style.surface }
        }

        ColumnLayout {
            anchors.centerIn: parent
            spacing: 12

            Image {
                Layout.alignment: Qt.AlignHCenter
                source: "cider-logo.svg"
                sourceSize: Qt.size(192, 192)
                Layout.preferredWidth: 88
                Layout.preferredHeight: 88
                fillMode: Image.PreserveAspectFit
                smooth: true
            }
            StyledText {
                Layout.alignment: Qt.AlignHCenter
                text: "Cider"
                font.pixelSize: 28
                font.weight: Font.Bold
                color: Style.surfaceText
            }
            StyledText {
                Layout.alignment: Qt.AlignHCenter
                text: window.displayTitle
                font.pixelSize: 13
                color: Style.surfaceVariantText
            }
            Rectangle {
                Layout.alignment: Qt.AlignHCenter
                Layout.topMargin: 6
                implicitWidth: loadingRow.implicitWidth + 32
                implicitHeight: 38
                radius: 19
                color: Style.surfaceContainerHigh

                RowLayout {
                    id: loadingRow
                    anchors.centerIn: parent
                    spacing: 10

                    DLoadingIndicator {
                        size: 22
                        running: !window.hasFrame
                        color: Style.primary
                        Layout.alignment: Qt.AlignVCenter
                    }
                    StyledText {
                        text: window.loadingStatus
                        font.pixelSize: 14
                        font.weight: Style.fontWeightMedium
                        color: Style.surfaceText
                        Layout.alignment: Qt.AlignVCenter
                    }
                    Rectangle {
                        Layout.preferredWidth: 1
                        Layout.preferredHeight: 14
                        color: Style.outlineVariant
                        Layout.alignment: Qt.AlignVCenter
                    }
                    StyledText {
                        text: String(window.session?.elapsedText || "00:00:00")
                        font.pixelSize: 13
                        isMonospace: true
                        color: Style.surfaceVariantText
                        Layout.alignment: Qt.AlignVCenter
                    }
                }
            }
            StyledText {
                Layout.alignment: Qt.AlignHCenter
                text: window.displayText + "  ·  " + window.graphicsName
                font.pixelSize: 12
                color: Style.surfaceVariantText
            }
        }
    }

    Rectangle {
        id: headerBar
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        height: window.headerHeight
        color: Style.surfaceContainerLow
        visible: !window.fullscreen || window.fullscreenReveal
        z: 40

        HoverHandler {
            id: headerHover
            onHoveredChanged: {
                if (hovered && window.fullscreen)
                    window.fullscreenReveal = true;
                hideTimer.restart();
            }
            onPointChanged: if (hovered) hideTimer.restart()
        }

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: 1
            color: Style.outlineVariant
        }

        MouseArea {
            anchors.fill: parent
            onPressed: {
                if (!window.fullscreen)
                    window.startSystemMove();
            }
            onDoubleClicked: window.tryToggleMaximize()
        }

        RowLayout {
            anchors.left: parent.left
            anchors.leftMargin: 14
            anchors.right: actions.left
            anchors.rightMargin: 12
            anchors.verticalCenter: parent.verticalCenter
            spacing: 10
            z: 1

            Image {
                source: "cider-logo.svg"
                sourceSize: Qt.size(64, 64)
                Layout.preferredWidth: 26
                Layout.preferredHeight: 26
                fillMode: Image.PreserveAspectFit
                smooth: true
                Layout.alignment: Qt.AlignVCenter
            }
            StyledText {
                Layout.fillWidth: true
                text: window.displayTitle
                font.pixelSize: 16
                font.weight: Font.DemiBold
                color: Style.surfaceText
                elide: Text.ElideRight
                Layout.alignment: Qt.AlignVCenter
            }
        }

        RowLayout {
            id: actions
            anchors.right: parent.right
            anchors.rightMargin: 12
            anchors.verticalCenter: parent.verticalCenter
            spacing: 8
            z: 1

            Rectangle {
                id: metaChip
                Layout.preferredWidth: metaRow.implicitWidth + 20
                Layout.preferredHeight: 26
                Layout.alignment: Qt.AlignVCenter
                radius: 13
                color: Style.surfaceContainerHigh

                RowLayout {
                    id: metaRow
                    anchors.centerIn: parent
                    spacing: 6

                    DIcon {
                        name: "desktop_windows"
                        size: 14
                        color: Style.surfaceVariantText
                        Layout.alignment: Qt.AlignVCenter
                    }
                    StyledText {
                        text: window.displayText
                        font.pixelSize: 12
                        color: Style.surfaceVariantText
                        Layout.alignment: Qt.AlignVCenter
                    }
                    Rectangle {
                        visible: window.fpsText !== ""
                        Layout.preferredWidth: 1
                        Layout.preferredHeight: 12
                        color: Style.outlineVariant
                        Layout.alignment: Qt.AlignVCenter
                    }
                    StyledText {
                        visible: window.fpsText !== ""
                        text: window.fpsText
                        font.pixelSize: 12
                        isMonospace: true
                        color: Style.surfaceVariantText
                        Layout.alignment: Qt.AlignVCenter
                    }
                }

                HoverHandler { id: metaHover }
                ToolTip.visible: metaHover.hovered
                ToolTip.text: window.graphicsName
                ToolTip.delay: 400
            }

            DButton {
                text: "调试"
                iconName: "terminal"
                variant: "text"
                buttonHeight: Style.buttonHeightXS
                minimumWidth: 0
                Layout.alignment: Qt.AlignVCenter
                onClicked: window.openDebug()
            }

            DActionButton {
                buttonSize: Style.buttonHeightXS
                iconSize: Style.iconSizeSmall
                iconColor: Style.onSurfaceVariant
                iconName: window.fullscreen ? "close_fullscreen" : "open_in_full"
                tooltipText: window.fullscreen ? "退出全屏（Ctrl+Alt+F）" : "全屏（Ctrl+Alt+F）"
                tooltipSide: "bottom"
                Layout.alignment: Qt.AlignVCenter
                onClicked: window.toggleFullscreen()
            }

            Item {
                Layout.preferredWidth: 1
                Layout.preferredHeight: 32
                Layout.alignment: Qt.AlignVCenter

                Rectangle {
                    anchors.centerIn: parent
                    width: 1
                    height: 20
                    color: Style.outlineVariant
                }
            }

            DActionButton {
                buttonSize: Style.buttonHeightXS
                iconSize: Style.iconSizeSmall
                iconColor: Style.onSurfaceVariant
                iconName: "minimize"
                tooltipText: "最小化"
                tooltipSide: "bottom"
                Layout.alignment: Qt.AlignVCenter
                onClicked: window.showMinimized()
            }

            DActionButton {
                buttonSize: Style.buttonHeightXS
                iconSize: Style.iconSizeSmall
                iconColor: Style.onSurfaceVariant
                iconName: window.maximized ? "fullscreen_exit" : "fullscreen"
                tooltipText: window.maximized ? "还原" : "最大化"
                tooltipSide: "bottom"
                Layout.alignment: Qt.AlignVCenter
                onClicked: window.tryToggleMaximize()
            }

            DActionButton {
                buttonSize: Style.buttonHeightXS
                iconSize: Style.iconSizeSmall
                iconColor: Style.onSecondaryContainer
                backgroundColor: Style.secondaryContainer
                iconName: "close"
                tooltipText: "关闭"
                tooltipSide: "bottom"
                Layout.alignment: Qt.AlignVCenter
                onClicked: window.close()
            }
        }
    }

    // Fullscreen: top-edge hover brings the toolbar back.
    MouseArea {
        id: topEdge
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        height: 14
        z: 35
        visible: window.fullscreen
        hoverEnabled: true
        acceptedButtons: Qt.NoButton
        onEntered: {
            window.fullscreenReveal = true;
            hideTimer.restart();
        }
        onExited: hideTimer.restart()
    }

    Rectangle {
        anchors.top: parent.top
        anchors.topMargin: 5
        anchors.horizontalCenter: parent.horizontalCenter
        width: 64
        height: 4
        radius: 2
        color: Style.outline
        opacity: 0.65
        visible: window.fullscreen && !window.fullscreenReveal
        z: 60
    }

    Timer {
        id: hideTimer
        interval: 3000
        repeat: false
        onTriggered: {
            if (window.fullscreen && !topEdge.containsMouse && !headerHover.hovered && !confirmStop.opened)
                window.fullscreenReveal = false;
        }
    }

    Repeater {
        model: [Qt.LeftEdge, Qt.TopEdge, Qt.RightEdge, Qt.BottomEdge,
                Qt.LeftEdge | Qt.TopEdge, Qt.RightEdge | Qt.TopEdge,
                Qt.LeftEdge | Qt.BottomEdge, Qt.RightEdge | Qt.BottomEdge]
        delegate: MouseArea {
            required property int modelData
            readonly property int grip: 6
            readonly property bool side: modelData & (Qt.LeftEdge | Qt.RightEdge)
            readonly property bool end: modelData & (Qt.TopEdge | Qt.BottomEdge)
            enabled: !window.maximized && !window.fullscreen
            width: side ? grip : parent.width - 2 * grip
            height: end ? grip : parent.height - 2 * grip
            x: !side ? grip : (modelData & Qt.LeftEdge) ? 0 : parent.width - grip
            y: !end ? grip : (modelData & Qt.TopEdge) ? 0 : parent.height - grip
            cursorShape: !side ? Qt.SizeVerCursor : !end ? Qt.SizeHorCursor
                : (x === 0) === (y === 0) ? Qt.SizeFDiagCursor : Qt.SizeBDiagCursor
            z: 100
            onPressed: window.startSystemResize(modelData)
        }
    }

    Dialog {
        id: confirmStop
        anchors.centerIn: parent
        modal: true
        focus: true
        padding: 24
        background: Rectangle {
            radius: 22
            color: Style.surfaceContainer
            border.width: 1
            border.color: Style.outlineVariant
        }
        contentItem: ColumnLayout {
            spacing: 16
            StyledText {
                Layout.fillWidth: true
                text: "停止 Cider 桌面？"
                font.pixelSize: 19
                font.weight: Font.DemiBold
                color: Style.surfaceText
            }
            StyledText {
                Layout.fillWidth: true
                Layout.preferredWidth: 360
                text: "macOS 桌面正在运行。停止后 Cider 会话将结束，未保存的内容可能会丢失。"
                color: Style.surfaceVariantText
                font.pixelSize: 14
                wrapMode: Text.Wrap
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                spacing: 8
                DButton {
                    text: "取消"
                    variant: "text"
                    onClicked: confirmStop.close()
                }
                DButton {
                    text: "停止 Cider"
                    danger: true
                    onClicked: {
                        confirmStop.close();
                        window.session.stop();
                    }
                }
            }
        }
    }
}
