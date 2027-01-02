// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import qs.DCommon.Widgets
import qs.DCommon.Common

DCard {
    id: card
    required property var facts

    function fact(key) {
        const value = card.facts ? card.facts[key] : "";
        return value == null || !String(value).trim() ? "—" : String(value);
    }

    Layout.fillWidth: true; implicitHeight: body.implicitHeight + 32
    pad: 16; restRadius: Style.cornerRadiusXL; color: Style.surfaceContainer
    Accessible.role: Accessible.Pane; Accessible.name: "实机环境概览"

    component GroupHeader: RowLayout {
        id: head
        property string icon: ""
        property string title: ""
        property string detail: ""
        Layout.fillWidth: true
        spacing: 8
        DIcon { name: head.icon; size: 16; color: Style.primary; Layout.alignment: Qt.AlignVCenter }
        StyledText { text: head.title; font.pixelSize: 13; font.weight: Style.shiftedFontWeight(Font.DemiBold); color: Style.surfaceText }
        StyledText { Layout.fillWidth: true; text: head.detail; font.pixelSize: 12; color: Style.surfaceVariantText; elide: Text.ElideRight }
    }

    component Fact: DCard {
        pad: 0
        id: tile
        property string icon: ""
        property string label: ""
        property string value: ""
        implicitHeight: content.implicitHeight + 20
        restRadius: Style.cornerRadiusM
        color: Style.surfaceContainerHigh
        Accessible.role: Accessible.StaticText
        Accessible.name: tile.label + "：" + tile.value
        RowLayout {
            id: content
            anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 10
            spacing: 10
            DIcon { name: tile.icon; size: 18; color: Style.primary; Layout.alignment: Qt.AlignTop }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2
                StyledText { Layout.fillWidth: true; text: tile.label; font.pixelSize: 11; color: Style.surfaceVariantText }
                StyledText {
                    Layout.fillWidth: true; text: tile.value; font.pixelSize: 13
                    font.weight: Style.fontWeightMedium; color: Style.surfaceText
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
            }
        }
    }

    ColumnLayout {
        id: body
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        spacing: 10

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            DIcon { name: "monitor_heart"; size: 20; color: Style.primary; Layout.alignment: Qt.AlignVCenter }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2
                StyledText { Layout.fillWidth: true; text: "实机环境概览"; font.pixelSize: 16; font.weight: Style.shiftedFontWeight(Font.DemiBold); color: Style.surfaceText }
                StyledText { Layout.fillWidth: true; text: "只读采集的 macOS 镜像与 Linux 主机信息"; font.pixelSize: 12; color: Style.surfaceVariantText; wrapMode: Text.Wrap }
            }
        }

        GroupHeader { icon: "desktop_windows"; title: "macOS 镜像"; detail: "只读根目录中的系统版本" }
        GridLayout {
            Layout.fillWidth: true; columns: 2; columnSpacing: 10; rowSpacing: 8
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "info"; label: "系统版本"; value: card.fact("guest") }
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "build"; label: "构建版本"; value: card.fact("build") }
        }

        GroupHeader { icon: "computer"; title: "Linux 主机"; detail: "内核、资源与显示环境" }
        GridLayout {
            Layout.fillWidth: true; columns: 2; columnSpacing: 10; rowSpacing: 8
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "terminal"; label: "内核"; value: card.fact("kernel") }
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "devices"; label: "架构"; value: card.fact("arch") }
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "developer_board"; label: "处理器"; value: card.fact("cpu") }
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "memory"; label: "内存"; value: card.fact("memory") }
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "monitor"; label: "显示环境"; value: card.fact("display") }
            Fact { Layout.fillWidth: true; Layout.preferredWidth: 0; icon: "straighten"; label: "内存页大小"; value: card.fact("pageSize") }
        }
    }
}
