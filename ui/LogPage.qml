// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Quickshell
import qs.DCommon.Common
import qs.DCommon.Widgets
ColumnLayout {
    id: root
    required property var session
    implicitWidth: 780; implicitHeight: 568
    Layout.fillWidth: true; Layout.fillHeight: true
    spacing: 12
    Accessible.role: Accessible.Pane; Accessible.name: "会话日志"
    property string query: ""
    property int channel: 0
    property var matchMap: []
    readonly property string needle: query.trim().toLowerCase()
    readonly property bool hasFilter: channel !== 0 || needle.length > 0
    readonly property color stderrColor: Style.isLightMode ? Qt.darker(Style.warning, 1.9) : Style.warning
    readonly property string summary: !session.logs.count ? "暂无输出" : hasFilter ? "显示 " + filteredLogs.count + " / 共 " + session.logs.count + " 行" : "共 " + session.logs.count + " 行"
    function matches(line, kind) {
        if ((channel === 1 && kind !== "out") || (channel === 2 && kind !== "err"))
            return false;
        return !needle || line.toLowerCase().indexOf(needle) !== -1;
    }
    function rebuild() {
        filteredLogs.clear(); matchMap = [];
        const logs = session.logs;
        for (let i = 0; i < logs.count; ++i) {
            const row = logs.get(i), keep = matches(row.line, row.kind);
            matchMap.push(keep);
            if (keep) filteredLogs.append({ line: row.line, kind: row.kind });
        }
        afterChange();
    }
    function afterChange() {
        if (!view.count) view.follow = true;
        if (view.follow) Qt.callLater(view.positionViewAtEnd);
    }
    function clearFilters() { query = ""; channel = 0; }
    function lineColor(kind) {
        return kind === "info" ? Style.primary : kind === "failure" ? Style.error : kind === "err" ? stderrColor : Style.surfaceText;
    }
    function openLogDir() {
        const dir = session.logDir || "";
        if (!dir) return;
        Qt.openUrlExternally("file://" + dir.split("/").map(encodeURIComponent).join("/"));
    }
    onQueryChanged: { if (view) { view.follow = true; rebuild(); } }
    onChannelChanged: { if (view) { view.follow = true; rebuild(); } }
    Component.onCompleted: rebuild()
    ListModel { id: filteredLogs }
    Connections {
        target: root.session
        function onStarting() {
            root.clearFilters();
            view.follow = true;
        }
    }
    Connections {
        target: root.session.logs
        function onRowsInserted(parent, first, last) {
            if (first !== root.matchMap.length) return root.rebuild();
            for (let i = first; i <= last; ++i) {
                const row = root.session.logs.get(i), keep = root.matches(row.line, row.kind);
                root.matchMap.push(keep);
                if (keep) filteredLogs.append({ line: row.line, kind: row.kind });
            }
            root.afterChange();
        }
        function onRowsRemoved(parent, first, last) {
            if (first !== 0) return root.rebuild();
            let removed = 0;
            for (let i = first; i <= last; ++i) if (root.matchMap[i]) ++removed;
            root.matchMap.splice(first, last - first + 1);
            if (removed) filteredLogs.remove(0, removed);
            root.afterChange();
        }
        function onModelReset() { root.rebuild(); }
        function onDataChanged(topLeft, bottomRight, roles) { root.rebuild(); }
    }
    RowLayout {
        Layout.fillWidth: true
        spacing: 10
        DIcon { name: "bug_report"; size: 20; color: Style.primary }
        StyledText { text: "桌面详细日志"; font.pixelSize: 14; font.weight: Font.Medium }
        DToggle {
            hideText: true
            checked: root.session.config.verbose
            enabled: !root.session.running
            Accessible.name: "详细记录 GPU 和面板统计"
            onToggled: checked => root.session.config.verbose = checked
        }
        StyledText {
            Layout.fillWidth: true
            text: root.session.config.verbose ? "GPU 详细输出与面板统计 · 保留临时目录" : "下次桌面启动生效"
            elide: Text.ElideRight
            font.pixelSize: 12
            color: Style.surfaceVariantText
        }
        DButton {
            variant: "tonal"
            iconName: reportTimer.running ? "check" : "content_copy"
            text: reportTimer.running ? "已复制" : "复制诊断"
            tooltipText: "复制当前环境与检查结果，不包含命令和运行日志"
            enabled: !root.session.checking
            onClicked: {
                const f = root.session.facts, cfg = root.session.config;
                Quickshell.clipboardText = [
                    "Cider / " + cfg.mode,
                    "macOS " + f.guest + " (" + f.build + ")",
                    [f.kernel, f.arch, f.pageSize, f.display].join(" · "),
                    [f.cpu, f.memory].join(" · "),
                    cfg.mode === "desktop" ? [cfg.graphics, cfg.resolution, cfg.refreshHz || "auto"].join(" · ") : "",
                    root.session.issues.join("\n") || "环境检查通过"
                ].filter(Boolean).join("\n");
                reportTimer.restart();
            }
            Timer { id: reportTimer; interval: 1500 }
        }
    }
    DCard {
        Layout.fillWidth: true; Layout.fillHeight: true
        pad: 14; restRadius: Style.cornerRadiusXL; color: Style.surfaceContainer
        Accessible.name: "会话日志"
        ColumnLayout {
            anchors.fill: parent; spacing: 10
            RowLayout {
                Layout.fillWidth: true; spacing: 8
                DLoadingIndicator { visible: root.session.running; size: 18; Layout.alignment: Qt.AlignVCenter }
                DIcon { visible: !root.session.running; name: "flag"; size: 18; color: Style.surfaceVariantText; Layout.alignment: Qt.AlignVCenter }
                StyledText {
                    text: root.session.resultText || (root.session.running ? "运行中" : "未启动")
                    font.pixelSize: 14; font.weight: Style.fontWeightMedium; elide: Text.ElideRight
                    color: root.session.running ? Style.primary : Style.surfaceText
                }
                DIcon { name: "schedule"; size: 16; color: Style.surfaceVariantText; Layout.alignment: Qt.AlignVCenter }
                StyledText { text: root.session.elapsedText || "00:00:00"; font.pixelSize: 13; color: Style.surfaceVariantText; font.family: Style.fontFor("mono") }
                DIcon {
                    visible: !!root.session.lastMode
                    name: root.session.lastMode === "cli" ? "terminal" : "desktop_windows"
                    size: 16; color: Style.surfaceVariantText; Layout.alignment: Qt.AlignVCenter
                }
                StyledText { visible: !!root.session.lastMode; text: root.session.lastMode === "cli" ? "命令行" : "桌面"; font.pixelSize: 13; color: Style.surfaceVariantText }
                Item { Layout.fillWidth: true }
                DButton {
                    visible: root.session.logDir.length > 0
                    text: "日志目录"; iconName: "folder_open"; variant: "tonal"
                    buttonHeight: 34; minimumWidth: 0; horizontalPadding: 12
                    tooltipText: root.session.logDir
                    Accessible.description: root.session.logDir
                    onClicked: root.openLogDir()
                }
            }
            StyledText {
                visible: root.session.logDir.length > 0; Layout.fillWidth: true
                text: root.session.logDir; elide: Text.ElideMiddle
                font.pixelSize: 12; font.family: Style.fontFor("mono"); color: Style.surfaceVariantText
            }
            RowLayout {
                Layout.fillWidth: true; spacing: 8
                DSearchField {
                    id: searchField; Layout.fillWidth: true; Layout.minimumWidth: 140
                    placeholderText: "搜索日志…"; Accessible.name: "搜索日志"
                    onTextEdited: root.query = text
                    onCleared: root.query = ""
                }
                Binding { target: searchField; property: "text"; value: root.query; restoreMode: Binding.RestoreNone }
                DButtonGroup {
                    Layout.alignment: Qt.AlignVCenter; model: ["全部", "标准输出", "标准错误"]
                    size: "small"; buttonHeight: 34; minButtonWidth: 48; buttonPadding: 12; textSize: 13; spacing: 3
                    checkEnabled: false; currentIndex: root.channel
                    selectedColor: Style.primaryContainer; selectedContentColor: Style.onPrimaryContainer
                    unselectedColor: Style.surfaceContainerHigh; unselectedContentColor: Style.surfaceVariantText
                    onSelectionChanged: (index, selected) => { if (selected && root.channel !== index) root.channel = index; }
                }
            }
            RowLayout {
                Layout.fillWidth: true; spacing: 8
                StyledText { Layout.fillWidth: true; text: root.summary; elide: Text.ElideRight; font.pixelSize: 13; color: Style.surfaceVariantText }
                DButton {
                    visible: root.session.running; enabled: !root.session.stopping
                    text: root.session.stopping ? "正在停止" : "停止会话"; reserveText: "停止会话"
                    iconName: "stop"; variant: "tonal"; danger: true; buttonHeight: 34; minimumWidth: 0; horizontalPadding: 12
                    onClicked: root.session.stop()
                }
                DButton {
                    text: copied.running ? "已复制" : "复制结果"; reserveText: "复制结果"
                    iconName: copied.running ? "check" : "content_copy"
                    variant: "tonal"; buttonHeight: 34; minimumWidth: 0; horizontalPadding: 12
                    enabled: view.count > 0; tooltipText: "复制当前筛选后的日志"
                    onClicked: {
                        const lines = [];
                        for (let i = 0; i < filteredLogs.count; ++i) lines.push(filteredLogs.get(i).line);
                        Quickshell.clipboardText = lines.join("\n"); copied.restart();
                    }
                }
                DIconButton { iconName: "delete_sweep"; tooltipText: "清空日志"; enabled: root.session.logs.count > 0; onClicked: root.session.logs.clear() }
                Timer { id: copied; interval: 1400 }
            }
            Rectangle {
                Layout.fillWidth: true; Layout.fillHeight: true; Layout.minimumHeight: 120
                radius: Style.cornerRadiusL; color: Style.surfaceContainerLow
                border.width: 1; border.color: Style.outlineVariant; clip: true
                ListView {
                    id: view
                    anchors.fill: parent; anchors.margins: 12
                    clip: true; spacing: 6; model: filteredLogs; reuseItems: true
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: ScrollBar {}
                    property bool follow: true
                    onMovementEnded: follow = atYEnd
                    onFlickStarted: follow = false
                    delegate: TextEdit {
                        required property string line
                        required property string kind
                        width: view.width - 14; text: line
                        readOnly: true; selectByMouse: true
                        textFormat: TextEdit.PlainText; wrapMode: TextEdit.WrapAnywhere
                        color: root.lineColor(kind); selectionColor: Style.primary; selectedTextColor: Style.primaryText
                        font.family: Style.fontFor("mono"); font.pixelSize: 13
                    }
                }
                ColumnLayout {
                    visible: view.count === 0
                    anchors.centerIn: parent; width: Math.min(parent.width - 48, 360); spacing: 10
                    DMaterialShape {
                        Layout.alignment: Qt.AlignHCenter
                        visible: view.height >= 214
                        Layout.preferredWidth: root.session.logs.count ? 72 : 88; Layout.preferredHeight: Layout.preferredWidth
                        shape: root.session.logs.count ? "cookie4" : "cookie9"
                        color: root.session.logs.count ? Style.surfaceContainerHigh : Style.primaryContainer
                        DIcon {
                            anchors.centerIn: parent; name: root.session.logs.count ? "search_off" : "terminal"
                            size: root.session.logs.count ? 32 : 38
                            color: root.session.logs.count ? Style.surfaceVariantText : Style.onPrimaryContainer
                        }
                    }
                    StyledText {
                        Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; wrapMode: Text.WordWrap
                        text: root.session.logs.count ? "没有匹配的日志" : (root.session.running ? "等待新的输出" : "暂无会话日志")
                        font.pixelSize: 18; font.weight: Font.DemiBold
                    }
                    StyledText {
                        Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; wrapMode: Text.WordWrap
                        text: root.session.logs.count ? "尝试更换关键词或输出通道。" : "桌面启动脚本和命令行的输出会显示在这里。"
                        color: Style.surfaceVariantText; font.pixelSize: 14
                    }
                    DButton {
                        visible: root.session.logs.count > 0 || !root.session.running
                        Layout.topMargin: 4; Layout.alignment: Qt.AlignHCenter; variant: "tonal"
                        text: root.session.logs.count ? "清除筛选" : "前往启动台"
                        iconName: root.session.logs.count ? "filter_alt_off" : "rocket_launch"
                        onClicked: root.session.logs.count > 0 ? root.clearFilters() : root.session.home()
                    }
                }
                DButton {
                    anchors.bottom: parent.bottom; anchors.horizontalCenter: parent.horizontalCenter; anchors.bottomMargin: 14
                    visible: view.count > 0 && !view.follow && !view.atYEnd
                    text: "跟随输出"; iconName: "arrow_downward"; variant: "tonal"; buttonHeight: 34
                    onClicked: { view.follow = true; view.positionViewAtEnd(); }
                }
            }
        }
    }
}
