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
    property bool waitingForData: false
    onActivityChanged: {
        waitingForData = false;
        if (activity.startsWith("下载 "))
            idleTimer.restart();
        else
            idleTimer.stop();
    }
    Timer {
        id: idleTimer
        interval: 10000
        onTriggered: page.waitingForData = installer.running && !page.cancelling
    }
    property var tools: []
    property var unfinished: []
    property string currentBuild: ""
    property string discardBuild: ""
    property bool discardOnStop: false
    property bool skipOffer: false
    property bool canInstall: false
    readonly property string fallback: tools.find(tool => tool !== "aria2c") || ""
    readonly property bool busy: installer.running || apt.running || cleaner.running
    readonly property bool locked: session.running || busy || listing.running
    onBusyChanged: session.installing = busy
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
        discardOnStop = false;
        currentBuild = args[0] === "download" ? args[1] : "";
        activity = "正在准备…";
        installer.exec(command.concat(args));
    }
    function download(build) {
        if (locked) return;
        currentBuild = build;
        if (tools.includes("aria2c") || skipOffer)
            start(["download", build]);
        else
            offer.open();
    }
    function confirmDiscard(build) {
        discardBuild = build;
        discardDialog.open();
    }
    function stop(discard) {
        if (!installer.running || cancelling) return;
        discardOnStop = discard;
        cancelling = true;
        activity = "正在停止…";
        installer.signal(15);
    }
    function clearCache(build) {
        activity = "正在清除下载文件…";
        cleaner.exec(command.concat(["discard", build]));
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
                page.tools = data.tools;
                page.unfinished = data.pending;
                page.canInstall = data.canInstall;
                page.location = data.path;
                page.free = data.free;
            } catch (e) {
                page.failed = true;
                page.activity = catalogError.text.trim() || "系统库读取失败";
            }
        }
    }
    CiderDialog {
        id: offer
        heading: "安装 aria2 下载器？"
        message: page.canInstall
            ? "aria2 支持断点续传，会根据磁盘选择下载方式。安装需要系统授权。" +
              (page.fallback ? "也可以直接使用 " + page.fallback + " 下载。" : "")
            : "未找到图形授权工具。可运行 sudo apt install aria2 安装下载器。"
        action: page.canInstall ? "安装并下载" : "知道了"
        alternative: page.fallback ? "使用 " + page.fallback : ""
        onConfirmed: {
            if (!page.canInstall) return;
            page.failed = false;
            page.activity = "正在安装 aria2，请在系统窗口完成认证…";
            apt.exec(["/usr/bin/pkexec", "/usr/bin/apt-get", "-y", "--no-remove", "install", "aria2"]);
        }
        onChoseAlternative: {
            page.skipOffer = true;
            page.start(["download", page.currentBuild]);
        }
    }
    Process {
        id: apt
        stdout: SplitParser { onRead: line => page.session.log(line, "info") }
        stderr: SplitParser { onRead: line => page.session.log(line, "info") }
        onExited: (code, status) => {
            if (code || status) {
                page.skipOffer = !!page.fallback;
                if (!page.fallback) {
                    page.failed = true;
                    page.activity = "未安装 aria2。请先安装 aria2、wget 或 curl。";
                    return;
                }
                page.session.log("未安装 aria2，改用 " + page.fallback, "info");
            }
            Qt.callLater(() => page.start(["download", page.currentBuild]));
        }
    }
    CiderDialog {
        id: discardDialog
        heading: installer.running ? "取消并删除下载？" : "删除下载缓存？"
        message: "将清除 " + page.discardBuild + " 的镜像缓存和下载分片。下次需要重新下载。已安装的系统和本地镜像会保留。"
        action: "确认删除"
        destructive: true
        onConfirmed: {
            if (installer.running && page.currentBuild === page.discardBuild)
                page.stop(true);
            else if (!page.locked)
                page.clearCache(page.discardBuild);
        }
    }
    Process {
        id: cleaner
        stderr: StdioCollector { id: cleanupError }
        onExited: (code, status) => {
            page.failed = !!code || !!status;
            page.activity = page.failed ? cleanupError.text.trim() || "清理失败" : "已清除下载缓存。";
            listing.exec(page.command.concat(["list"]));
        }
    }
    Process {
        id: installer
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
            discardDialog.close();
            if (page.cancelling && page.failed) {
                if (page.discardOnStop && page.currentBuild) {
                    page.clearCache(page.currentBuild);
                    return;
                }
                page.activity = page.currentBuild ? "已暂停。可在下方继续下载或清理缓存。" : "已取消导入。";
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
            RowLayout {
                Layout.fillWidth: true
                StyledText { Layout.fillWidth: true; text: "安装 macOS"; font.pixelSize: 24; font.weight: Font.Bold }
                DIcon { name: "download"; color: Style.primary; size: 18 }
                Note { Layout.fillWidth: false; text: "下载器 · " + (page.tools.includes("aria2c") ? "aria2" : page.fallback || "待安装") }
            }
            Note { text: "从 Apple 下载，自动校验、解包并配置。建议每套预留 60 GB。更换系统库不会移动已安装的系统。" }
            RowLayout {
                spacing: 12
                Layout.fillWidth: true
                Repeater {
                    model: page.releases
                    delegate: DCard {
                        id: card
                        required property var modelData
                        required property int index
                        Layout.fillWidth: true
                        Layout.preferredWidth: 220
                        implicitHeight: 206
                        restRadius: Style.cornerRadiusXL
                        pad: 0
                        color: Style.surfaceContainer
                        readonly property bool cached: page.unfinished.some(file => file.buildid === modelData.buildid)
                        readonly property color accent: ["#255e50", "#305786", "#803e56"][index]
                        DCard {
                            width: parent.width - 16
                            x: 8; y: 8; height: 91
                            pad: 0
                            restRadius: Style.cornerRadiusL
                            color: card.accent
                            DMaterialShape {
                                anchors.right: parent.right; anchors.rightMargin: 9
                                anchors.verticalCenter: parent.verticalCenter
                                width: Math.min(72, parent.width * 0.34); height: width
                                shape: ["cookie9", "softBurst", "pentagon"][card.index]
                                color: ["#8ce2bc", "#9cd1ff", "#ffb4cb"][card.index]
                                rotation: [10, 0, 15][card.index]
                                DIcon {
                                    anchors.centerIn: parent
                                    rotation: -parent.rotation
                                    name: ["forest", "water_drop", "mountain_flag"][card.index]
                                    color: card.accent; size: parent.width * 0.46
                                }
                            }
                            Column {
                                x: 14; y: 17; spacing: 5
                                StyledText { text: page.archName(card.modelData.arch); color: "white"; font.pixelSize: 12; font.weight: Font.DemiBold }
                                StyledText { text: "macOS " + card.modelData.version.split(".")[0]; color: "white"; font.pixelSize: card.width < 230 ? 20 : 24; font.weight: Font.Bold }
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
                            iconName: card.cached ? "resume" : "download"
                            text: card.cached ? "继续安装" : "下载并安装"
                            enabled: !page.locked
                            onClicked: page.download(card.modelData.buildid)
                        }
                    }
                }
            }
            RowLayout {
                visible: installer.running || page.activity.length > 0
                Layout.fillWidth: true
                DLoadingIndicator { visible: page.busy; running: visible; size: 28; color: Style.primary }
                Note { text: page.activity; color: page.failed ? Style.error : Style.surfaceText }
                DButton {
                    visible: installer.running
                    enabled: !page.cancelling
                    variant: "tonal"
                    text: page.cancelling ? "正在停止" : page.currentBuild ? "暂停" : "取消导入"
                    onClicked: page.stop(false)
                }
                DButton {
                    visible: installer.running && !!page.currentBuild
                    enabled: !page.cancelling
                    text: "取消并删除"; danger: true; variant: "text"
                    onClicked: page.confirmDiscard(page.currentBuild)
                }
            }
            Note {
                visible: page.waitingForData && installer.running && !page.cancelling
                text: "进度暂未更新，正在等待磁盘写入或网络响应。暂停后可以继续下载。"
            }
            DLinearProgress {
                Layout.fillWidth: true
                visible: installer.running && page.percent >= 0
                value: Math.max(0, page.percent) / 100
                thickness: 7
            }
            Repeater {
                model: page.busy ? [] : page.unfinished
                delegate: DCard {
                    id: partial
                    required property var modelData
                    Layout.fillWidth: true
                    pad: 12
                    implicitHeight: cacheRow.implicitHeight + pad * 2
                    restRadius: Style.cornerRadiusL
                    RowLayout {
                        id: cacheRow
                        anchors.fill: parent
                        spacing: 10
                        DIcon { name: "download_for_offline"; color: Style.primary; size: 22 }
                        Note {
                            text: "macOS " + partial.modelData.version + "  ·  下载缓存  " +
                                  (partial.modelData.bytes >= 1e9 ? (partial.modelData.bytes / 1e9).toFixed(2) + " GB"
                                                                : (partial.modelData.bytes / 1e6).toFixed(1) + " MB")
                        }
                        DButton { enabled: !page.locked; text: "继续"; variant: "tonal"; onClicked: page.download(partial.modelData.buildid) }
                        DButton { enabled: !page.locked; text: "清除"; variant: "text"; danger: true; onClicked: page.confirmDiscard(partial.modelData.buildid) }
                    }
                }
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
