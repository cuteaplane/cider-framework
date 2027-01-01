// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Dialogs
import Quickshell.Io
import qs.DCommon.Common
import qs.DCommon.Widgets

Item {
    id: page
    required property var session
    property var systems: []
    property var releases: []
    property string location: ""
    property double free: 0
    property string activity: ""
    property string localArch: "x86_64"
    property bool failed: false
    property bool cancelling: false
    property real percent: -1
    readonly property bool locked: session.running || installer.running || listing.running
    readonly property var command: ["python3", "-B", "-u", session.repo + "/ui/systems.py"]
        .concat(session.config.libraryDir ? ["--library", session.config.libraryDir] : [])

    function changeLocation(path) {
        if (locked) return;
        session.config.libraryDir = path;
        systems = [];
        releases = [];
        location = path;
        activity = "";
        failed = false;
        listing.exec(command.concat(["list"]));
    }

    Component.onCompleted: listing.exec(command.concat(["list"]))
    function start(args) {
        if (locked) return;
        failed = false;
        cancelling = false;
        percent = -1;
        activity = "正在准备…";
        installer.exec(command.concat(args));
    }
    function importPath(url) {
        const path = String(url);
        if (path.startsWith("file:///"))
            start(["install", localArch, decodeURIComponent(path.substring(7))]);
    }
    function archName(a) { return a === "arm64e" ? "ARM64e" : "Intel x86_64"; }

    Process {
        id: listing
        stdout: StdioCollector { id: catalog }
        stderr: StdioCollector { id: catalogError }
        onExited: code => {
            try {
                const data = JSON.parse(catalog.text);
                page.systems = data.systems;
                page.releases = data.releases;
                page.location = data.path;
                page.free = data.free;
            } catch (e) {
                page.failed = true;
                page.activity = catalogError.text.trim() || "系统库读取失败";
            }
        }
    }
    Process {
        id: installer
        onRunningChanged: page.session.installing = running
        stdout: StdioCollector { id: result }
        stderr: SplitParser {
            onRead: line => {
                const parts = line.split(" ");
                page.session.log(line, "info");
                const match = /^下载 ([0-9.]+)%/.exec(line);
                page.percent = match ? Number(match[1]) : -1;
                if (parts[0] === "progress")
                    page.activity = "正在解包  ·  " + (Number(parts[1]) / 1e9).toFixed(2) + " GB  ·  " + parts[2] + " 个文件";
                else if (parts[0] === "step")
                    page.activity = "准备系统  ·  " + parts[1];
                else if (line.trim())
                    page.activity = line.trim();
            }
        }
        onExited: (code, status) => {
            page.failed = !!code || !!status;
            if (page.cancelling) {
                page.activity = "已停止。重新选择同一版本可以继续下载。";
                page.failed = false;
            } else if (!page.failed) {
                try {
                    const item = JSON.parse(result.text);
                    page.activity = "已安装 macOS " + item.version;
                    page.session.selectSystem(item);
                } catch (e) {
                    page.failed = true;
                    page.activity = "安装未完成，请查看调试日志。";
                }
            }
            listing.exec(page.command.concat(["list"]));
        }
    }
    FolderDialog {
        id: storage
        title: "选择安装位置，将在此处建立 Cider Systems 文件夹"
        onAccepted: {
            const url = String(selectedFolder);
            if (url.startsWith("file:///"))
                page.changeLocation(decodeURIComponent(url.substring(7)).replace(/\/$/, "") + "/Cider Systems");
        }
    }
    FolderDialog {
        id: folder
        title: "选择已合并的 macOS 根目录"
        onAccepted: page.importPath(selectedFolder)
    }
    FileDialog {
        id: image
        title: "选择本地安装镜像"
        onAccepted: page.importPath(selectedFile)
    }
    component Note: StyledText {
        Layout.fillWidth: true
        font.pixelSize: 13
        color: Style.surfaceVariantText
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    DFlickable {
        id: scroll
        anchors.fill: parent
        clip: true
        contentWidth: width
        contentHeight: body.implicitHeight + 16
        ColumnLayout {
            id: body
            width: scroll.width
            spacing: 14
            StyledText { text: "安装 macOS"; font.pixelSize: 24; font.weight: Font.Bold }
            Note { text: "从 Apple 下载，自动校验、解包并配置。建议每套预留 60 GB。更换系统库不会移动已安装的系统。" }
            RowLayout {
                spacing: 12
                Layout.fillWidth: true
                Repeater {
                    model: page.releases
                    delegate: Rectangle {
                        id: card
                        required property var modelData
                        required property int index
                        Layout.fillWidth: true
                        Layout.preferredWidth: 220
                        implicitHeight: 206
                        radius: Style.cornerRadiusXL
                        color: Style.surfaceContainer
                        readonly property color accent: ["#245f50", "#255789", "#804052"][index]
                        Rectangle {
                            width: parent.width - 16
                            x: 8; y: 8; height: 91
                            radius: Style.cornerRadiusL
                            color: card.accent
                            clip: true
                            Repeater {
                                model: 3
                                delegate: Rectangle {
                                    required property int index
                                    width: 75; height: width; radius: width / 2
                                    x: parent.width - 119 + index * 18
                                    y: 8
                                    color: "#18ffffff"
                                }
                            }
                            Column {
                                x: 14; y: 15; spacing: 5
                                StyledText { text: page.archName(card.modelData.arch); color: "white"; font.pixelSize: 12; font.weight: Font.DemiBold }
                                StyledText { text: "macOS " + card.modelData.version.split(".")[0]; color: "white"; font.pixelSize: 24; font.weight: Font.Bold }
                            }
                        }
                        StyledText {
                            x: 14; y: 111; width: parent.width - 28
                            text: card.modelData.version + "  ·  " + (card.modelData.filesize / 1e9).toFixed(1) + " GB"
                            color: Style.surfaceVariantText; font.pixelSize: 13; elide: Text.ElideRight
                        }
                        DButton {
                            anchors.horizontalCenter: parent.horizontalCenter
                            y: 145
                            iconName: "download"
                            text: "下载并安装"
                            enabled: !page.locked
                            onClicked: page.start(["download", card.modelData.buildid])
                        }
                    }
                }
            }
            RowLayout {
                visible: installer.running || page.activity.length > 0
                Layout.fillWidth: true
                DSpinner { visible: installer.running; running: visible; size: 20; strokeWidth: 2; color: Style.primary }
                Note { text: page.activity; color: page.failed ? Style.error : Style.surfaceText }
                DButton {
                    visible: installer.running
                    enabled: !page.cancelling
                    variant: "tonal"
                    text: page.cancelling ? "正在停止" : "取消"
                    onClicked: { page.cancelling = true; installer.signal(15); }
                }
            }
            Rectangle {
                Layout.fillWidth: true; implicitHeight: 6; radius: 3
                visible: installer.running && page.percent >= 0
                color: Style.surfaceContainerHighest
                Rectangle { width: parent.width * Math.max(0, page.percent) / 100; height: parent.height; radius: 3; color: Style.primary }
            }
            RowLayout {
                Layout.fillWidth: true
                enabled: !page.locked
                Note { text: "系统库  ·  可用 " + (page.free / 1e9).toFixed(1) + " GB\n" + page.location }
                DButton { text: "默认位置"; variant: "text"; visible: !!page.session.config.libraryDir; onClicked: page.changeLocation("") }
                DButton { text: "更换位置"; variant: "tonal"; iconName: "folder"; onClicked: storage.open() }
            }
            StyledText { text: "已安装  ·  " + page.systems.length; font.pixelSize: 18; font.weight: Font.DemiBold }
            Note { visible: page.systems.length === 0; text: "安装后可在这里切换系统。Intel 默认启动桌面，ARM64e 默认运行 uname，图形桌面需另外配置 GPU。" }
            Repeater {
                model: page.systems
                delegate: RowLayout {
                    id: itemRow
                    required property var modelData
                    Layout.fillWidth: true
                    DIcon { name: "computer"; color: Style.primary; size: 24 }
                    Note { text: "macOS " + itemRow.modelData.version + "  ·  " + page.archName(itemRow.modelData.arch) + "  ·  " + itemRow.modelData.build; color: Style.surfaceText }
                    DButton {
                        text: page.session.config.rootDir === itemRow.modelData.root ? "当前系统" : "切换"
                        enabled: !page.locked
                        variant: "tonal"
                        onClicked: page.session.selectSystem(itemRow.modelData)
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true; enabled: !page.locked
                DButtonGroup {
                    model: ["Intel", "ARM64e"]; currentIndex: page.localArch === "x86_64" ? 0 : 1
                    checkEnabled: false; minButtonWidth: 76; buttonHeight: 36
                    onSelectionChanged: (index, selected) => { if (selected) page.localArch = index ? "arm64e" : "x86_64"; }
                }
                Item { Layout.fillWidth: true }
                DButton { text: "本地镜像"; variant: "tonal"; onClicked: image.open() }
                DButton { text: "导入目录"; variant: "tonal"; onClicked: folder.open() }
            }
            Note { text: "支持列表中对应的 IPSW、已合并的系统目录和兼容布局的 Intel APFS 容器镜像。仅使用你有权使用的系统。" }
        }
    }
}
