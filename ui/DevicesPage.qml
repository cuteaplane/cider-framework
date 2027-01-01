// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Dialogs
import qs.DCommon.Common
import qs.DCommon.Widgets

Item {
    id: page
    required property var session
    readonly property var config: session.config
    readonly property bool intel: config.arch === "x86_64"
    readonly property bool locked: session.running || session.installing
    // Each row uses an explicit launcher setting. Device adapters own the
    // actual transport, prerequisite checks and guest-specific implementation.
    readonly property var bridges: [
        { key: "battery", name: "电池", icon: "battery_charging_full", hint: "在桌面中同步 Linux 的电量和充电状态。", intelOnly: true },
        { key: "network", name: "网络", icon: "language", hint: "允许桌面使用宿主网络。Intel 需配置 DNS 桥。", intelOnly: false },
        { key: "audio", name: "音频输出", icon: "volume_up", hint: "通过 Linux 播放音频，需要配置客体音频驱动。", intelOnly: true }
    ]
    FolderDialog {
        id: picker
        title: "选择要共享给 macOS 的文件夹"
        onAccepted: {
            if (page.locked || !page.intel) return;
            page.config.shareWritable = false;
            page.config.shareDir = decodeURIComponent(String(selectedFolder).substring(7));
        }
    }
    component Detail: StyledText {
        Layout.fillWidth: true
        color: Style.surfaceVariantText
        textFormat: Text.PlainText
        font.pixelSize: 13
        wrapMode: Text.Wrap
    }
    DFlickable {
        id: scroll
        anchors.fill: parent
        clip: true
        contentWidth: width
        contentHeight: content.implicitHeight + 16
        ColumnLayout {
            id: content
            width: scroll.width
            spacing: 14
            StyledText { text: "文件共享"; font.pixelSize: 22; font.weight: Font.Bold }
            DCard {
                pad: 0
                Layout.fillWidth: true
                implicitHeight: share.implicitHeight + 36
                color: Style.surfaceContainer
                restRadius: Style.cornerRadiusXL
                ColumnLayout {
                    id: share
                    anchors { left: parent.left; top: parent.top; right: parent.right; margins: 18 }
                    spacing: 12
                    RowLayout {
                        DMaterialShape {
                            implicitWidth: 44; implicitHeight: 44
                            shape: "cookie9"; color: Style.primaryContainer
                            DIcon { anchors.centerIn: parent; name: "folder_shared"; color: Style.onPrimaryContainer; size: 23 }
                        }
                        StyledText { Layout.fillWidth: true; text: "Linux → macOS"; font.pixelSize: 16; font.weight: Font.DemiBold }
                        DButton {
                            text: page.config.shareDir ? "更换文件夹" : "选择文件夹"
                            enabled: page.intel && !page.locked
                            onClicked: picker.open()
                        }
                        DButton {
                            text: "断开"; variant: "tonal"; visible: !!page.config.shareDir
                            enabled: !page.locked
                            onClicked: { page.config.shareDir = ""; page.config.shareWritable = false; }
                        }
                    }
                    Detail {
                        text: page.intel ? (page.config.shareDir || "选择一个专用文件夹，默认只读。") +
                              "\n在访达中按 ⇧⌘G，前往 /Users/Shared/Cider。重启启动器后需重新授权。" : "当前仅支持 Intel 系统。"
                    }
                    RowLayout {
                        visible: page.intel && !!page.config.shareDir
                        Detail { text: "允许写入和删除宿主文件"; color: page.config.shareWritable ? Style.error : Style.surfaceText }
                        DToggle {
                            hideText: true; checked: page.config.shareWritable; enabled: !page.locked
                            Accessible.name: "允许修改共享目录"
                            onToggled: checked => page.config.shareWritable = checked
                        }
                    }
                }
            }
            RowLayout {
                StyledText { Layout.fillWidth: true; text: "桌面设备"; font.pixelSize: 20; font.weight: Font.DemiBold }
                DButton { text: "配置组件路径"; variant: "text"; iconName: "tune"; onClicked: page.session.environment() }
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 3
                Repeater {
                    model: page.bridges
                    delegate: DCard {
                        pad: 0
                        id: adapter
                        required property var modelData
                        required property int index
                        readonly property bool supported: !modelData.intelOnly || page.intel
                        Layout.fillWidth: true
                        implicitHeight: row.implicitHeight + 26
                        restRadius: Style.cornerRadiusS
                        topLeftRadius: index === 0 ? Style.cornerRadiusXL : restRadius
                        topRightRadius: topLeftRadius
                        bottomLeftRadius: index === page.bridges.length - 1 ? Style.cornerRadiusXL : restRadius
                        bottomRightRadius: bottomLeftRadius
                        color: Style.surfaceContainer
                        RowLayout {
                            id: row
                            anchors { left: parent.left; right: parent.right; verticalCenter: parent.verticalCenter; margins: 16 }
                            spacing: 16
                            DMaterialShape {
                                implicitWidth: 42; implicitHeight: 42
                                shape: adapter.modelData.key === "battery" ? "pill" : adapter.modelData.key === "network" ? "cookie9" : "pentagon"
                                color: adapter.supported && page.config[adapter.modelData.key] ? Style.primaryContainer : Style.surfaceContainerHighest
                                DIcon { anchors.centerIn: parent; name: adapter.modelData.icon; color: Style.surfaceText; size: 21 }
                            }
                            ColumnLayout {
                                Layout.fillWidth: true
                                StyledText { text: adapter.modelData.name; font.pixelSize: 15; font.weight: Font.DemiBold }
                                Detail { text: adapter.supported ? adapter.modelData.hint : "当前仅支持 Intel 桌面。" }
                            }
                            DToggle {
                                hideText: true
                                enabled: !page.locked && adapter.supported
                                checked: adapter.supported && page.config[adapter.modelData.key]
                                Accessible.name: adapter.modelData.name
                                onToggled: checked => page.config[adapter.modelData.key] = checked
                            }
                        }
                    }
                }
            }
            Detail { text: "启动前会检查所需组件。设备设置从下一次桌面启动生效。" }
        }
    }
}
