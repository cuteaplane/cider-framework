// SPDX-License-Identifier: GPL-3.0-or-later
//@ pragma AppId cider-framework
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Quickshell
import qs.DCommon.Common
import qs.DCommon.Widgets

ShellRoot {
    id: shell
    readonly property bool dark: controller.config.dark
    readonly property var pages: [
        { name: "启动台", icon: "space_dashboard" },
        { name: "设置", icon: "tune" },
        { name: "调试", icon: "terminal" },
        { name: "系统库", icon: "download_for_offline" },
        { name: "设备与共享", icon: "devices" }
    ]

    Component.onCompleted: Quickshell.watchFiles = false
    Binding {
        target: Style
        property: "theme"
        value: ({
            isLightMode: !shell.dark,
            shapeMorph: true,
            // DCommon's frame solver needs an optional Quickshell extension.
            reduceMotion: typeof Quickshell.springFrameCoefficients !== "function",
            springPreset: name => {
                const spec = Style.springSpecs?.[name] ?? [700, 42];
                return { stiffness: spec[0], damping: spec[1], mass: 1 };
            },
            pillControls: true,
            primary: shell.dark ? "#ffb29d" : "#ae3e26",
            primaryText: shell.dark ? "#581808" : "#ffffff",
            primaryContainer: shell.dark ? "#62362f" : "#ffdfd4",
            onPrimaryContainer: shell.dark ? "#ffddd1" : "#8e2e18",
            secondary: shell.dark ? "#edc1b6" : "#77564f",
            secondaryContainer: shell.dark ? "#523c39" : "#f7e4dd",
            onSecondaryContainer: shell.dark ? "#ffded4" : "#6b362b",
            surface: shell.dark ? "#191717" : "#f8f6f4",
            surfaceText: shell.dark ? "#f6ede9" : "#2b2422",
            surfaceVariantText: shell.dark ? "#cec0bb" : "#706560",
            surfaceVariant: shell.dark ? "#504441" : "#eadeda",
            surfaceContainer: shell.dark ? "#252222" : "#ffffff",
            surfaceContainerLow: shell.dark ? "#201d1d" : "#fdfbf9",
            surfaceContainerHigh: shell.dark ? "#332f2e" : "#f4f1ef",
            surfaceContainerHighest: shell.dark ? "#443e3d" : "#eae5e2",
            outlineVariant: shell.dark ? "#463f3d" : "#e7e0dc",
            outline: shell.dark ? "#a59993" : "#91847e",
            error: shell.dark ? "#ffb4ab" : "#aa2929",
            errorContainer: shell.dark ? "#612929" : "#ffdad7",
            onErrorContainer: shell.dark ? "#ffdad7" : "#7f1c1c"
        })
    }

    CiderSession {
        id: controller
        property var desktopWindow: null
        openDesktop: function() {
            // Keep the CLI usable when the optional compositor module is absent.
            const component = Qt.createComponent("DesktopDisplay.qml", Component.PreferSynchronous);
            if (component.status === Component.Ready)
                desktopWindow = component.createObject(shell, { session: controller, launcher: window });
            if (desktopWindow && desktopWindow.created)
                return true;
            log("请检查 Qt Wayland Compositor（qml6-module-qtwayland-compositor）及运行目录。\n"
                + component.errorString(), "failure");
            return false;
        }
        onNavigate: (page, section) => {
            if (page === 1)
                settings.currentIndex = section;
            stack.currentIndex = page;
        }
        onFinished: {
            if (desktopWindow) {
                desktopWindow.destroy();
                desktopWindow = null;
            }
            if (window.quitAfterStop)
                Qt.quit();
            else
                confirmClose.close();
        }
    }

    ApplicationWindow {
        id: window
        property bool quitAfterStop: false
        Binding { target: controller; property: "screenScale"; value: Screen.devicePixelRatio }
        readonly property bool compact: width < 910
        width: 1040
        height: 680
        minimumWidth: 740
        minimumHeight: 550
        title: "Cider Framework"
        flags: Qt.Window | Qt.FramelessWindowHint | Qt.WindowMinMaxButtonsHint | Qt.WindowCloseButtonHint
        readonly property bool maximized: visibility === Window.Maximized
        visible: true
        color: Style.surface
        onClosing: event => {
            if (controller.installing) {
                event.accepted = false;
                controller.systems();
            } else if (controller.running) {
                event.accepted = false;
                confirmClose.open();
            } else {
                Qt.quit();
            }
        }
        Shortcut { sequences: [StandardKey.Quit]; onActivated: window.close() }
        Shortcut { sequence: "Ctrl+1"; onActivated: controller.home() }
        Shortcut { sequence: "Ctrl+2"; onActivated: stack.currentIndex = 1 }
        Shortcut { sequence: "Ctrl+3"; onActivated: stack.currentIndex = 2 }
        Shortcut { sequence: "Ctrl+4"; onActivated: controller.systems() }
        Shortcut { sequence: "Ctrl+5"; onActivated: controller.devices() }
        Shortcut { sequence: "Ctrl+M"; onActivated: window.showMinimized() }

        RowLayout {
            anchors.fill: parent
            spacing: 0
            Rectangle {
                Layout.fillHeight: true
                Layout.preferredWidth: window.compact ? 82 : 208
                color: Style.surfaceContainerLow
                Rectangle { anchors.right: parent.right; height: parent.height; width: 1; color: Style.outlineVariant }
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 14
                    spacing: 6
                    RowLayout {
                        Layout.topMargin: 9
                        Layout.leftMargin: window.compact ? 4 : 8
                        Layout.bottomMargin: 32
                        spacing: 11
                        Image {
                            source: "cider-logo.svg"
                            sourceSize: Qt.size(96, 96)
                            Layout.preferredWidth: 46
                            Layout.preferredHeight: 46
                        }
                        Column {
                            visible: !window.compact
                            StyledText { text: "Cider"; font.pixelSize: 23; font.weight: Font.Bold }
                            StyledText { text: "Framework"; font.pixelSize: 13; color: Style.surfaceVariantText }
                        }
                    }
                    Repeater {
                        model: [0, 3, 4, 1, 2].map(i => Object.assign({ page: i }, shell.pages[i]))
                        delegate: StyledButton {
                            id: nav
                            required property int index
                            required property var modelData
                            readonly property bool current: stack.currentIndex === modelData.page
                            Layout.fillWidth: true
                            Layout.preferredHeight: 48
                            Accessible.name: modelData.name
                            Accessible.role: Accessible.PageTab
                            Accessible.selected: current
                            onClicked: stack.currentIndex = modelData.page
                            radius: pressed ? Style.cornerRadiusM : 24
                            color: current ? Style.primaryContainer : hovered ? Style.surfaceContainerHigh : "transparent"
                            Behavior on radius {
                                enabled: !Style.reduceMotion
                                DAnim { easing.bezierCurve: Style.expressiveCurves.expressiveFastSpatial }
                            }
                            Behavior on color {
                                enabled: !Style.reduceMotion
                                DColorAnim {}
                            }
                            border.width: visualFocus ? 2 : 0
                            border.color: Style.primary
                            ToolTip.visible: hovered && window.compact
                            ToolTip.text: modelData.name
                            contentItem: RowLayout {
                                spacing: 14
                                DIcon {
                                    Layout.leftMargin: window.compact ? 0 : 17
                                    Layout.alignment: Qt.AlignHCenter
                                    name: nav.modelData.icon
                                    size: 22
                                    filled: nav.current
                                    color: nav.current ? Style.onPrimaryContainer : Style.surfaceVariantText
                                }
                                StyledText {
                                    visible: !window.compact
                                    Layout.fillWidth: true
                                    text: nav.modelData.name
                                    color: nav.current ? Style.onPrimaryContainer : Style.surfaceText
                                    font.pixelSize: 15
                                    font.weight: nav.current ? Font.DemiBold : Font.Normal
                                }
                            }
                        }
                    }
                    Item { Layout.fillHeight: true }
                    RowLayout {
                        Layout.alignment: Qt.AlignHCenter
                        Layout.bottomMargin: 9
                        spacing: 9
                        DIcon { name: "science"; size: 18; color: Style.surfaceVariantText }
                        StyledText {
                            visible: !window.compact
                            text: "Alpha 0.2  /  Linux"
                            font.pixelSize: 13
                            color: Style.surfaceVariantText
                        }
                    }
                }
            }
            ColumnLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.margins: window.compact ? 18 : 26
                spacing: 20
                DWindowHeader {
                    Layout.fillWidth: true
                    title: shell.pages[stack.currentIndex].name
                    titleAlignment: Text.AlignLeft
                    titleFontSize: 24
                    titleWeight: Font.DemiBold
                    verticalPadding: 0
                    horizontalPadding: 0
                    closeTooltipText: "关闭"
                    onCloseRequested: window.close()
                    controls: QtObject {
                        readonly property var targetWindow: window
                        readonly property bool canMinimize: true
                        readonly property bool canMaximize: true
                        function tryStartMove() { window.startSystemMove(); }
                        function tryMinimize() { window.showMinimized(); }
                        function tryToggleMaximize() {
                            if (window.maximized)
                                window.showNormal();
                            else
                                window.showMaximized();
                        }
                    }
                    RowLayout {
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: 8
                        DLoadingIndicator {
                            visible: controller.checking || controller.stopping
                            size: 22
                        }
                        Rectangle {
                            visible: !controller.checking && !controller.stopping
                            implicitWidth: 8
                            implicitHeight: 8
                            radius: 4
                            color: controller.running || controller.ready ? (shell.dark ? "#89dbab" : "#218453") : "#da8d2a"
                        }
                        StyledText { text: controller.statusText; font.pixelSize: 14; color: Style.surfaceVariantText }
                    }
                    DIconButton {
                        variant: "tonal"
                        iconName: shell.dark ? "light_mode" : "dark_mode"
                        tooltipText: shell.dark ? "切换到浅色" : "切换到深色"
                        onClicked: controller.config.dark = !shell.dark
                    }
                    Rectangle {
                        anchors.verticalCenter: parent.verticalCenter
                        width: 1
                        height: 22
                        color: Style.outlineVariant
                    }
                }
                StyledText {
                    Layout.fillWidth: true
                    visible: controller.configError !== ""
                    text: controller.configError
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    color: Style.error
                    font.pixelSize: 13
                }
                StackLayout {
                    id: stack
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Layout.maximumWidth: 1080
                    Layout.alignment: Qt.AlignHCenter
                    currentIndex: 0
                    onCurrentIndexChanged: if (!Style.reduceMotion) enterPage.restart()
                    transform: Translate { id: slide }
                    ParallelAnimation {
                        id: enterPage
                        DAnim {
                            target: slide
                            property: "y"
                            from: 18
                            to: 0
                            duration: Style.expressiveDurations.expressiveFastSpatial
                            easing.bezierCurve: Style.expressiveCurves.expressiveFastSpatial
                        }
                        DAnim {
                            target: stack
                            property: "opacity"
                            from: 0.3
                            to: 1
                            duration: Style.expressiveDurations.expressiveEffects
                        }
                    }
                    LaunchPage { session: controller }
                    ColumnLayout {
                        spacing: 14
                        RowLayout {
                            Layout.fillWidth: true
                            DButtonGroup {
                                model: ["运行环境", "桌面选项"]
                                currentIndex: settings.currentIndex
                                checkEnabled: false
                                minButtonWidth: 118
                                buttonHeight: 40
                                onSelectionChanged: (index, selected) => {
                                    if (selected)
                                        settings.currentIndex = index;
                                }
                            }
                            Item { Layout.fillWidth: true }
                            DButton {
                                text: "返回启动台"
                                iconName: "arrow_back"
                                variant: "text"
                                onClicked: controller.home()
                            }
                        }
                        StackLayout {
                            id: settings
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            EnvironmentPage { session: controller }
                            SessionSettings { session: controller }
                        }
                    }
                    LogPage { session: controller }
                    SystemsPage { session: controller }
                    DevicesPage { session: controller }
                }
            }
        }

        // Frameless on both X11 and Wayland. Leave resizing to the compositor.
        Repeater {
            model: [Qt.LeftEdge, Qt.TopEdge, Qt.RightEdge, Qt.BottomEdge,
                    Qt.LeftEdge | Qt.TopEdge, Qt.RightEdge | Qt.TopEdge,
                    Qt.LeftEdge | Qt.BottomEdge, Qt.RightEdge | Qt.BottomEdge]
            delegate: MouseArea {
                required property int modelData
                readonly property int grip: 6
                readonly property bool side: modelData & (Qt.LeftEdge | Qt.RightEdge)
                readonly property bool end: modelData & (Qt.TopEdge | Qt.BottomEdge)
                enabled: !window.maximized
                width: side ? grip : parent.width - 2 * grip
                height: end ? grip : parent.height - 2 * grip
                x: !side ? grip : (modelData & Qt.LeftEdge) ? 0 : parent.width - grip
                y: !end ? grip : (modelData & Qt.TopEdge) ? 0 : parent.height - grip
                cursorShape: !side ? Qt.SizeVerCursor : !end ? Qt.SizeHorCursor
                    : (x === 0) === (y === 0) ? Qt.SizeFDiagCursor : Qt.SizeBDiagCursor
                onPressed: window.startSystemResize(modelData)
            }
        }

        Dialog {
            id: confirmClose
            anchors.centerIn: parent
            modal: true
            padding: 24
            background: Rectangle { radius: 22; color: Style.surfaceContainer }
            contentItem: ColumnLayout {
                spacing: 16
                StyledText { text: "停止会话并退出？"; font.pixelSize: 19; font.weight: Font.DemiBold }
                StyledText { text: "正在运行的程序将被终止，未保存的更改可能会丢失。"; color: Style.surfaceVariantText }
                RowLayout {
                    Layout.alignment: Qt.AlignRight
                    DButton { text: "取消"; variant: "text"; onClicked: confirmClose.close() }
                    DButton {
                        text: "停止并退出"
                        danger: true
                        onClicked: {
                            window.quitAfterStop = true;
                            confirmClose.close();
                            controller.stop();
                        }
                    }
                }
            }
        }
    }
}
