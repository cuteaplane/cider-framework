// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import qs.DCommon.Widgets
import qs.DCommon.Common

Item {
    id: root

    required property var session

    implicitWidth: 780
    implicitHeight: 600
    Layout.fillWidth: true
    Layout.fillHeight: true
    Accessible.role: Accessible.Pane
    Accessible.name: "启动台"

    readonly property bool isCli: session.config.mode === "cli"
    readonly property bool needsSystem: !session.ready && !canRestore && session.facts.guest === "未识别"
    readonly property bool hasIssues: !session.checking && session.issues.length > 0
    readonly property bool invalidCommand: isCli && hasIssues && !session.preview
    readonly property bool canRestore: !isCli && hasIssues && !!session.restoreDevice
    readonly property var config: session.config
    readonly property string graphicsName: ({panel: "Wayland 面板", gpu: "GPU 加速", direct: "GPU 直出"})[config.graphics]
    readonly property string displaySummary: {
        const d = session.display || {};
        let screen = (config.resolution || "").replace("x", " × ");
        if (d.backingWidth && d.backingHeight
                && (d.backingWidth !== d.logicalWidth || d.backingHeight !== d.logicalHeight))
            screen += " → " + d.backingWidth + " × " + d.backingHeight + " (" + d.scale + "×)";
        let refresh = config.refreshHz ? config.refreshHz + " Hz" : "自动刷新率";
        if (config.refreshHz && d.refreshLimited && d.effectiveRefreshHz)
            refresh = config.refreshHz + " Hz → " + d.effectiveRefreshHz + " Hz";
        return root.graphicsName + " · " + screen + " · " + refresh;
    }
    readonly property var presets: [
        { label: "uname -m", command: "/usr/bin/uname -m" },
        { label: "uname -s", command: "/usr/bin/uname -s" },
        { label: "SystemVersion", command: "/bin/cat /System/Library/CoreServices/SystemVersion.plist" },
        { label: "uname | cat", command: "/bin/sh -c '/usr/bin/uname -m | /bin/cat'" }
    ]
    component SummaryRow: DCard {
        id: row
        required property string title
        required property string value
        required property string icon
        width: parent.width
        height: 72
        restRadius: Style.cornerRadiusL
        pad: 16
        clickable: true
        interactive: true
        color: Style.surfaceContainerHigh
        Accessible.name: title + "：" + value
        Accessible.role: Accessible.Button
        RowLayout {
            anchors.fill: parent
            spacing: 15
            DIcon { name: row.icon; size: 24; color: Style.primary }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 4
                StyledText {
                    Layout.fillWidth: true
                    text: row.title
                    font.weight: Font.DemiBold
                    font.pixelSize: 15
                    elide: Text.ElideRight
                }
                StyledText {
                    Layout.fillWidth: true
                    text: row.value
                    textFormat: Text.PlainText
                    font.pixelSize: 13
                    elide: Text.ElideMiddle
                    color: Style.surfaceVariantText
                }
            }
            DIcon { name: "chevron_right"; color: Style.surfaceVariantText; size: 21 }
        }
    }

    DFlickable {
        id: scroller

        anchors.fill: parent
        clip: true
        fadeEdges: false
        contentWidth: width
        contentHeight: contentColumn.implicitHeight

        Column {
            id: contentColumn

            width: scroller.width
            spacing: 14

            // Hero: sunset illustration on the right, launch action on the pale left.
            Item {
                id: hero

                width: parent.width
                height: Math.min(272, Math.max(184, scroller.height - cardColumn.implicitHeight - 54))

                Landscape {
                    anchors.fill: parent
                }

                Column {
                    anchors.left: parent.left
                    anchors.leftMargin: 24
                    anchors.verticalCenter: parent.verticalCenter
                    width: Math.min(parent.width * 0.43, 370)
                    spacing: 0

                    Row {
                        spacing: 6

                        DIcon {
                            name: root.isCli ? "terminal" : "desktop_windows"
                            size: 16
                            color: Style.surfaceVariantText
                        }

                        StyledText {
                            text: root.config.arch === "arm64e" ? "APPLE  /  arm64e" : "INTEL  /  x86_64"
                            font.pixelSize: 11
                            font.weight: Style.shiftedFontWeight(Font.DemiBold)
                            font.letterSpacing: 1.1
                            color: Style.surfaceVariantText
                        }
                    }

                    Item {
                        width: 1
                        height: 6
                    }

                    StyledText {
                        width: parent.width
                        text: root.isCli ? "运行命令" : "macOS 桌面"
                        font.pixelSize: Style.fontSizeXXLarge
                        font.weight: Font.Bold
                        color: Style.surfaceText
                        wrapMode: Text.NoWrap
                        elide: Text.ElideRight
                    }

                    Item {
                        width: 1
                        height: 14
                    }

                    DButton {
                        readonly property bool activeSession: root.session.running
                        text: activeSession ? "停止会话" : root.needsSystem ? "安装 macOS" : root.invalidCommand ? "编辑命令" : root.canRestore ? "准备并启动" : !root.session.ready ? "检查环境"
                            : root.isCli ? "执行命令" : "启动桌面"
                        iconName: activeSession ? "stop_circle" : root.invalidCommand ? "edit" : root.canRestore ? "build" : !root.session.ready ? "fact_check"
                            : root.isCli ? "terminal" : "play_arrow"
                        danger: activeSession
                        buttonHeight: Style.buttonHeightM
                        busy: root.session.stopping || root.session.checking
                        enabled: !busy && !root.session.installing
                        onClicked: {
                            if (activeSession)
                                root.session.stop();
                            else if (root.needsSystem)
                                root.session.systems();
                            else if (root.invalidCommand)
                                commandField.setFocus(true);
                            else if (root.session.ready || root.canRestore)
                                root.session.start();
                            else
                                root.session.environment();
                        }
                    }

                    Item {
                        width: 1
                        height: 10
                    }

                    Row {
                        width: parent.width
                        spacing: 6

                        DIcon {
                            name: root.session.running ? "timer" : root.hasIssues ? "error_outline" : "info"
                            size: 16
                            color: root.hasIssues ? Style.error : Style.surfaceVariantText
                        }

                        StyledText {
                            width: parent.width - 22
                            text: {
                                if (root.session.running)
                                    return "已运行 " + root.session.elapsedText;
                                if (root.session.checking)
                                    return "正在检查运行环境…";
                                if (root.invalidCommand)
                                    return "请修正下方的命令";
                                if (root.canRestore)
                                    return "只读挂载 " + root.session.restoreDevice;
                                if (root.hasIssues)
                                    return root.session.issues.length + " 项环境配置需要处理";
                                if (root.isCli)
                                    return "在 macOS 用户态中执行";
                                return root.config.network ? "将共享宿主网络与 DNS" : "网络隔离 · 已准备就绪";
                            }
                            font.pixelSize: 13
                            color: Style.surfaceText
                            wrapMode: Text.NoWrap
                            maximumLineCount: 1
                            elide: Text.ElideRight
                        }
                    }
                }
            }

            // Launch options card
            DCard {
                pad: 0
                width: parent.width
                implicitHeight: cardColumn.implicitHeight + 40
                height: implicitHeight
                restRadius: Style.cornerRadiusXL
                color: Style.surfaceContainer

                Column {
                    id: cardColumn

                    x: 20
                    y: 20
                    width: parent.width - 40
                    height: implicitHeight
                    spacing: 12

                    RowLayout {
                        width: parent.width
                        spacing: 8

                        DIcon {
                            name: "widgets"
                            size: 20
                            color: Style.primary
                            Layout.alignment: Qt.AlignVCenter
                        }

                        StyledText {
                            Layout.fillWidth: true
                            text: "启动模式"
                            font.pixelSize: 16
                            font.weight: Style.shiftedFontWeight(Font.DemiBold)
                            color: Style.surfaceText
                        }

                        DButtonGroup {
                            id: modeGroup

                            Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                            model: ["桌面", "命令行"]
                            size: "small"
                            buttonHeight: 34
                            minButtonWidth: 64
                            buttonPadding: 14
                            textSize: 13
                            spacing: 3
                            checkEnabled: false
                            selectedColor: Style.primary
                            selectedContentColor: Style.onPrimary
                            unselectedColor: Style.surfaceContainerHigh
                            unselectedContentColor: Style.surfaceVariantText
                            enabled: !root.session.running
                            currentIndex: root.session.config.mode === "cli" ? 1 : 0
                            onSelectionChanged: (index, selected) => {
                                if (!selected)
                                    return;
                                const next = index === 1 ? "cli" : "desktop";
                                if (root.session.config.mode !== next)
                                    root.session.config.mode = next;
                            }
                        }
                    }

                    SummaryRow {
                        title: root.session.facts.guest && root.session.facts.guest !== "未识别"
                            ? "macOS " + root.session.facts.guest + "  ·  " + root.session.facts.build : "运行环境"
                        value: root.needsSystem ? "打开系统库，选择要安装的版本" : root.config.rootDir
                        icon: "folder_open"
                        onClicked: root.session.systems()
                    }
                    SummaryRow {
                        visible: !root.isCli
                        title: root.displaySummary
                        value: [root.config.audio ? "音频开启" : "静音", root.config.network ? "共享网络" : "网络隔离",
                                root.config.battery ? "同步电量" : "电池关闭",
                                root.config.timeoutMinutes ? root.config.timeoutMinutes + " 分钟后停止" : "不限时"].join("    ·    ")
                        icon: "desktop_windows"
                        onClicked: root.session.desktop()
                    }
                    // CLI options
                    Column {
                        visible: root.isCli
                        width: parent.width
                        spacing: 10

                        DTextField {
                            id: commandField

                            width: parent.width
                            enabled: !root.session.running
                            expressive: true
                            controlHeight: 52
                            cornerRadius: 16
                            backgroundColor: Style.surfaceContainerHigh
                            placeholderText: "输入客体命令，例如 /usr/bin/uname -m"
                            leftIconName: "terminal"
                            leftIconSize: 20
                            showClearButton: true
                            isError: root.invalidCommand
                            supportingText: isError ? root.session.issues[0] : ""
                            font.pixelSize: 13
                            font.family: Style.fontFor("mono")
                            Accessible.name: "客体命令"
                            Accessible.description: "在客体环境中非交互执行的命令，不是宿主 shell"

                            onTextEdited: {
                                if (commandField.text !== root.session.config.command)
                                    root.session.config.command = commandField.text;
                            }
                            onCleared: root.session.config.command = ""
                            onAccepted: root.session.start()
                            onInputFocusedChanged: {
                                if (inputFocused)
                                    scroller.contentY = Math.max(0, scroller.contentHeight - scroller.height);
                            }
                        }

                        Row {
                            width: parent.width
                            spacing: 6

                            DIcon {
                                name: "info"
                                size: 16
                                color: Style.surfaceVariantText
                            }

                            StyledText {
                                width: parent.width - 22
                                text: "仅支持非交互命令。请输入 macOS 绝对路径与参数；管道使用 /bin/sh -c '…'。"
                                font.pixelSize: 12
                                color: Style.surfaceVariantText
                                wrapMode: Text.WordWrap
                            }
                        }

                        Column {
                            width: parent.width
                            spacing: 6

                            StyledText {
                                text: "快速示例"
                                font.pixelSize: 12
                                font.weight: Style.shiftedFontWeight(Font.DemiBold)
                                color: Style.surfaceVariantText
                            }

                            Flow {
                                width: parent.width
                                spacing: 6

                                Repeater {
                                    model: root.presets

                                    delegate: DButton {
                                        required property var modelData

                                        text: modelData.label
                                        variant: root.session.config.command === modelData.command ? "filled" : "tonal"
                                        buttonHeight: 34
                                        horizontalPadding: 12
                                        minimumWidth: 0
                                        enabled: !root.session.running
                                        tooltipText: modelData.command
                                        Accessible.name: "示例命令 " + modelData.command
                                        onClicked: root.session.config.command = modelData.command
                                    }
                                }
                            }
                        }
                    }
                }

                Binding {
                    target: commandField
                    property: "text"
                    value: root.session.config.command || ""
                    restoreMode: Binding.RestoreNone
                }
            }
        }
    }
}
