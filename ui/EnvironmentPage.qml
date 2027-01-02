// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import QtQuick.Dialogs
import Quickshell
import qs.DCommon.Widgets
import qs.DCommon.Common

Item {
    id: root
    required property var session
    readonly property var config: session.config
    readonly property bool cliMode: config.mode === "cli"
    readonly property bool locked: session.running || session.installing
    readonly property bool checking: session.checking
    readonly property bool ready: session.ready
    readonly property var issues: session.issues
    readonly property string previewText: session.preview || ""
    readonly property string statusText: checking ? "正在检查运行环境…" : ready ? "环境检查通过" : issues.length + " 项需要处理"
    property string pickerField: ""
    readonly property var componentFields: [
        { field: "CIDER_PANEL_BIN", label: "Wayland 面板", kind: "file" },
        { field: "CIDER_GPU_HOST", label: "GPU 宿主程序", kind: "file" },
        { field: "CIDER_GPU_BUNDLE", label: "图形资源包", kind: "folder" },
        { field: "CIDER_AUDIO_BIN", label: "音频后端", kind: "file" },
        { field: "CIDER_AUDIO_HAL", label: "音频驱动目录", kind: "folder" },
        { field: "CIDER_IDROID_DNS_BIN", label: "DNS 桥", kind: "file" }
    ]

    implicitWidth: 780; implicitHeight: 600
    Layout.fillWidth: true; Layout.fillHeight: true
    Accessible.role: Accessible.Pane; Accessible.name: "运行环境配置"

    function fieldValue(field) {
        return field.startsWith("CIDER_") ? (config.components[field] || "") : config[field];
    }
    function applyEdit(field, text) {
        if (locked || fieldValue(field) === text)
            return;
        if (field.startsWith("CIDER_")) {
            const paths = Object.assign({}, config.components);
            if (text)
                paths[field] = text;
            else
                delete paths[field];
            config.components = paths;
        } else {
            if (field === "rootDir") {
                config.shareDir = "";
                config.shareWritable = false;
            }
            config[field] = text;
        }
        savedTimer.restart();
    }
    function urlToPath(url) {
        let s = String(url);
        if (!s.startsWith("file://")) return s;
        s = s.substring(7);
        try { return decodeURIComponent(s); } catch (e) { return s; }
    }
    function pathToUrl(path) {
        if (!path || path.charAt(0) !== "/")
            return "";
        return "file://" + path.split("/").map(p => encodeURIComponent(p)).join("/");
    }
    function parentDir(path) {
        const i = path.lastIndexOf("/");
        return i <= 0 ? "/" : path.substring(0, i);
    }
    function openPicker(field, kind) {
        if (locked)
            return;
        pickerField = field;
        const current = fieldValue(field);
        if (kind === "folder") {
            folderDialog.currentFolder = pathToUrl(current);
            folderDialog.open();
        } else {
            fileDialog.currentFolder = pathToUrl(parentDir(current));
            fileDialog.selectedFile = pathToUrl(current);
            fileDialog.open();
        }
    }

    Timer { id: savedTimer; interval: 2200 }

    FolderDialog {
        id: folderDialog
        title: "选择目录"; acceptLabel: "选择"; rejectLabel: "取消"
        onAccepted: root.applyEdit(root.pickerField, root.urlToPath(selectedFolder))
    }

    FileDialog {
        id: fileDialog
        title: "选择可执行文件"; fileMode: FileDialog.OpenFile; acceptLabel: "选择"; rejectLabel: "取消"
        onAccepted: root.applyEdit(root.pickerField, root.urlToPath(selectedFile))
    }

    component PathRow: RowLayout {
        id: row
        property var page
        property string field: ""
        property string label: ""
        property string placeholder: ""
        property string kind: "folder"
        spacing: 8

        StyledText {
            Layout.preferredWidth: 140; Layout.alignment: Qt.AlignVCenter
            text: row.label; font.pixelSize: 14; font.weight: Style.fontWeightMedium
            color: Style.surfaceText; wrapMode: Text.WordWrap
        }
        DTextField {
            id: input
            Layout.fillWidth: true; Layout.minimumWidth: 160; expressive: true
            enabled: !row.page.locked; placeholderText: row.placeholder
            leftIconName: row.kind === "folder" ? "folder" : "terminal"
            isError: text.length > 0 && text.charAt(0) !== "/"
            supportingText: isError ? "请输入以 / 开头的绝对路径。" : ""
            Accessible.name: row.label
            showClearButton: row.field.startsWith("CIDER_")
            onCleared: row.page.applyEdit(row.field, "")
            onTextEdited: row.page.applyEdit(row.field, text)
        }
        Binding { target: input; property: "text"; value: row.page.fieldValue(row.field); restoreMode: Binding.RestoreNone }
        DButton {
            Layout.alignment: Qt.AlignVCenter
            text: "浏览"; iconName: row.kind === "folder" ? "folder_open" : "search"
            variant: "tonal"; enabled: !row.page.locked
            Accessible.name: "浏览" + row.label
            onClicked: row.page.openPicker(row.field, row.kind)
        }
    }

    DFlickable {
        id: scroller
        anchors.fill: parent
        clip: true
        fadeEdges: false
        contentWidth: width; contentHeight: contentColumn.implicitHeight + 2

        ColumnLayout {
            id: contentColumn
            width: scroller.width
            spacing: 14

            DCard {
                Layout.fillWidth: true; implicitHeight: pathsColumn.implicitHeight + 32
                pad: 16; restRadius: Style.cornerRadiusXL; color: Style.surfaceContainer
                Accessible.name: root.cliMode ? "命令行路径" : "桌面路径"

                ColumnLayout {
                    id: pathsColumn
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                    spacing: 12

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        DIcon { name: "folder_open"; size: 20; color: Style.primary; Layout.alignment: Qt.AlignVCenter }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            StyledText { Layout.fillWidth: true; text: root.cliMode ? "命令行路径" : "桌面路径"; font.pixelSize: 16; font.weight: Style.shiftedFontWeight(Font.DemiBold); color: Style.surfaceText }
                            StyledText {
                                Layout.fillWidth: true
                                text: root.cliMode ? "运行器会在只读根目录旁创建可写视图。" : "使用已挂载的合并根目录，桌面数据保存在独立的状态目录。"
                                font.pixelSize: 13
                                color: Style.surfaceVariantText
                            }
                        }
                        RowLayout {
                            spacing: 4
                            opacity: (root.locked || (savedTimer.running && !root.session.configError)) ? 1 : 0
                            Behavior on opacity { enabled: !Style.reduceMotion; NumberAnimation { duration: 160 } }
                            DIcon { name: root.locked ? "lock" : "check"; size: 14; color: Style.surfaceVariantText; Layout.alignment: Qt.AlignVCenter }
                            StyledText { text: root.locked ? "运行期间不可编辑" : "已自动保存"; font.pixelSize: 12; color: Style.surfaceVariantText }
                        }
                    }

                    DButtonGroup {
                        model: ["Intel x86_64", "ARM64e"]
                        currentIndex: root.config.arch === "arm64e" ? 1 : 0
                        enabled: !root.locked
                        checkEnabled: false
                        onSelectionChanged: (index, selected) => {
                            if (selected && (index === 1) !== (root.config.arch === "arm64e"))
                                root.session.selectArchitecture(index ? "arm64e" : "x86_64");
                        }
                    }
                    PathRow { Layout.fillWidth: true; page: root; field: "rootDir"; label: "macOS 只读根目录"; placeholder: "/path/to/macos-root"; kind: "folder" }
                    PathRow { Layout.fillWidth: true; page: root; field: "runner"; label: "cider 可执行文件"; placeholder: "/usr/local/bin/cider"; kind: "file" }
                    PathRow { Layout.fillWidth: true; visible: !root.cliMode && root.config.arch === "x86_64"; page: root; field: "stateDir"; label: "状态目录"; placeholder: "/home/user/.local/state/cider"; kind: "folder" }
                }
            }

            DCard {
                Layout.fillWidth: true; implicitHeight: checksColumn.implicitHeight + 32
                pad: 16; restRadius: Style.cornerRadiusXL; color: Style.surfaceContainer
                Accessible.name: "环境检查"

                ColumnLayout {
                    id: checksColumn
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                    spacing: 10

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        DIcon { name: "fact_check"; size: 20; color: Style.primary; Layout.alignment: Qt.AlignVCenter }
                        StyledText { Layout.fillWidth: true; text: "环境检查"; font.pixelSize: 16; font.weight: Style.shiftedFontWeight(Font.DemiBold); color: Style.surfaceText }
                        DButton {
                            text: root.checking ? "检查中…" : "重新检查"; reserveText: "重新检查"; iconName: "refresh"
                            variant: "tonal"; busy: root.checking; enabled: !root.checking
                            Accessible.name: "重新检查运行环境"; onClicked: root.session.check()
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        DSpinner { visible: root.checking; running: visible; size: 18; strokeWidth: 2; color: Style.primary; Layout.alignment: Qt.AlignVCenter }
                        DIcon { visible: !root.checking; name: root.ready ? "check_circle" : "error"; size: 20; color: root.ready ? Style.primary : Style.error; Layout.alignment: Qt.AlignVCenter }
                        StyledText { Layout.fillWidth: true; text: root.statusText; font.pixelSize: 14; font.weight: Style.fontWeightMedium; color: root.checking ? Style.surfaceVariantText : (root.ready ? Style.surfaceText : Style.error); wrapMode: Text.WordWrap }
                    }

                    Repeater {
                        model: root.checking ? [] : root.issues
                        delegate: RowLayout {
                            id: issueRow
                            required property string modelData
                            required property int index
                            Layout.fillWidth: true; spacing: 8
                            StyledText {
                                Layout.leftMargin: 28
                                Layout.fillWidth: true
                                text: (root.issues.length > 1 ? (issueRow.index + 1) + ". " : "") + issueRow.modelData
                                wrapMode: Text.Wrap
                                font.pixelSize: 13
                                color: Style.surfaceText
                            }
                        }
                    }

                }
            }

            DCollapsibleSection {
                visible: !root.cliMode
                title: "桌面组件路径"
                description: "可选。留空时优先使用环境变量，其次使用构建目录或启动脚本的默认路径。"
                showBackground: true
                Repeater {
                    model: root.componentFields
                    delegate: PathRow {
                        required property var modelData
                        Layout.fillWidth: true
                        page: root
                        field: modelData.field
                        label: modelData.label
                        kind: modelData.kind
                        placeholder: Quickshell.env(field) || field
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                spacing: 10
                DIcon { name: "save"; size: 18; color: Style.surfaceVariantText }
                StyledText { text: "配置文件"; font.pixelSize: 13 }
                StyledText {
                    Layout.fillWidth: true
                    text: root.session.configPath
                    textFormat: Text.PlainText
                    font.pixelSize: 13
                    color: Style.surfaceVariantText
                    elide: Text.ElideMiddle
                }
                DIconButton {
                    iconName: pathCopied.running ? "check" : "content_copy"
                    tooltipText: pathCopied.running ? "已复制" : "复制配置文件路径"
                    Accessible.name: "复制配置文件路径"
                    onClicked: {
                        Quickshell.clipboardText = root.session.configPath;
                        pathCopied.restart();
                    }
                    Timer { id: pathCopied; interval: 1400 }
                }
            }
            SystemFacts { facts: root.session.facts }
            DCard {
                visible: root.previewText.length > 0
                Layout.fillWidth: true; implicitHeight: previewColumn.implicitHeight + 32
                pad: 16; restRadius: Style.cornerRadiusXL; color: Style.surfaceContainer
                Accessible.name: "启动命令预览"

                ColumnLayout {
                    id: previewColumn
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                    spacing: 8

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        DIcon { name: "terminal"; size: 18; color: Style.primary; Layout.alignment: Qt.AlignVCenter }
                        StyledText { Layout.fillWidth: true; text: "启动命令预览"; font.pixelSize: 15; font.weight: Style.shiftedFontWeight(Font.DemiBold); color: Style.surfaceText }
                        DButton {
                            text: copied.running ? "已复制" : "复制命令"
                            iconName: copied.running ? "check" : "content_copy"
                            variant: "tonal"
                            onClicked: {
                                Quickshell.clipboardText = root.previewText;
                                copied.restart();
                            }
                            Timer { id: copied; interval: 1400 }
                        }
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: previewEdit.contentHeight + 20
                        radius: 12; color: Style.surfaceContainerHigh; border.width: 1; border.color: Style.outlineVariant
                        TextEdit {
                            id: previewEdit
                            x: 10; y: 10; width: parent.width - 20; height: contentHeight
                            text: root.previewText
                            readOnly: true; selectByMouse: true; persistentSelection: true
                            textFormat: TextEdit.PlainText; wrapMode: TextEdit.WrapAnywhere
                            color: Style.surfaceText; selectionColor: Style.primary; selectedTextColor: Style.primaryText
                            font.family: Style.fontFor("mono"); font.pixelSize: 13
                            Accessible.role: Accessible.StaticText; Accessible.name: "启动命令预览"; Accessible.description: root.previewText
                        }
                    }
                }
            }
        }
    }
}
