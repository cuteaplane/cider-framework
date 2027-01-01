// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts
import qs.DCommon.Widgets
import qs.DCommon.Common

Item {
    id: root

    required property var session

    readonly property var config: session.config
    readonly property bool locked: session.running
    readonly property string graphics: config.graphics || "panel"
    readonly property bool titleLocked: locked || graphics === "direct"
    readonly property int refreshHz: config.refreshHz || 0
    readonly property int timeoutMinutes: config.timeoutMinutes || 0
    readonly property string profile: config.profile || ""
    readonly property string seedDir: config.seedDir || ""
    readonly property bool keepSession: !!config.keepSession
    readonly property int renderScale: config.renderScale || 0
    readonly property var displayInfo: session.display || ({})
    readonly property string backingSummary: {
        const d = root.displayInfo;
        if (!d.backingWidth || !d.backingHeight) return "";
        const mode = d.scale > 1 ? d.scale + "× HiDPI" : "1× 原始像素";
        return "实际渲染 " + d.backingWidth + " × " + d.backingHeight
            + "（" + mode + "，" + (d.ppi || 140) + " PPI）";
    }
    readonly property string refreshWarning: {
        const d = root.displayInfo;
        if (!d.refreshLimited || !root.refreshHz) return "";
        return "当前 " + d.backingWidth + " × " + d.backingHeight + " 下 " + root.refreshHz
            + " Hz 超出 EDID 上限，启动时将按 " + (d.effectiveRefreshHz || 60) + " Hz 运行。";
    }
    readonly property real hostScale: session.screenScale > 0 ? session.screenScale : 1
    readonly property string hostScaleText: String(Math.round(root.hostScale * 100) / 100)
    readonly property int presetScale: root.hostScale > 1.01
        ? Math.min(4, Math.ceil(root.hostScale - 0.01)) : 1
    readonly property string presetResolution: Math.round(2880 / root.presetScale)
        + "x" + Math.round(1800 / root.presetScale)
    readonly property bool presetActive: config.mode === "desktop"
        && config.resolution === root.presetResolution && root.renderScale === 0
        && graphics === "direct" && refreshHz === 60
    readonly property bool dirty: refreshHz !== 0 || config.windowTitle !== "Cider macOS Desktop"
        || keepSession || timeoutMinutes !== 0 || profile !== "" || seedDir !== ""
        || config.graphics !== "panel" || config.resolution !== "1440x900" || root.renderScale !== 0
        || config.audio || config.battery || config.network
        || config.wifi || config.wifiControl || config.usbEnumerate || config.bluetooth || config.brightness || config.usbInterface !== ""
    readonly property var dimensions: ["1280x800", "1440x900", "1920x1080", "2560x1600", "2880x1800"]
    readonly property var refreshRates: [0, 60, 90, 120, 144]
    readonly property var refreshLabels: refreshRates.map(v => v === 0 ? "自动" : v + " Hz")
    readonly property var timeoutValues: [0, 5, 15, 30, 60]
    readonly property var timeoutLabels: timeoutValues.map(v => v === 0 ? "不限时" : v + " 分钟")
    readonly property var profileValues: ["", "MacBookPro16,2"]
    readonly property var profileLabels: ["使用脚本默认值", "MacBookPro16,2"]

    implicitWidth: 780; implicitHeight: 600
    Layout.fillWidth: true; Layout.fillHeight: true
    Accessible.role: Accessible.Pane; Accessible.name: "会话设置"

    function setField(field, value) {
        if (!locked && config[field] !== value) config[field] = value;
    }
    function applyPreset() {
        if (locked) return;
        setField("mode", "desktop"); setField("resolution", root.presetResolution);
        setField("renderScale", 0); setField("graphics", "direct"); setField("refreshHz", 60);
        session.home();
    }
    function resetDefaults() {
        if (locked) return;
        setField("refreshHz", 0); setField("windowTitle", "Cider macOS Desktop");
        setField("keepSession", false); setField("timeoutMinutes", 0);
        setField("profile", ""); setField("seedDir", "");
        setField("resolution", "1440x900"); setField("renderScale", 0); setField("graphics", "panel");
        setField("wifiControl", false); setField("usbEnumerate", false);
        setField("wifi", false); setField("bluetooth", false);
        setField("brightness", false); setField("usbInterface", "");
        setField("audio", false); setField("network", false); setField("battery", false);
    }

    component Label: StyledText {
        font.pixelSize: 13; font.weight: Style.shiftedFontWeight(Font.DemiBold); color: Style.surfaceVariantText
    }

    component Hint: StyledText {
        Layout.fillWidth: true; font.pixelSize: 13; color: Style.surfaceVariantText; wrapMode: Text.WordWrap
    }

    component Segments: DButtonGroup {
        id: segments
        required property string field
        required property var values
        fillWidth: true; buttonPadding: 8; minButtonWidth: 0; checkEnabled: false
        selectedColor: Style.primaryContainer; selectedContentColor: Style.onPrimaryContainer
        unselectedColor: Style.surfaceContainerHigh; unselectedContentColor: Style.surfaceVariantText
        currentIndex: values.indexOf(root.config[segments.field])
        enabled: !root.locked
        onSelectionChanged: (index, selected) => { if (selected) root.setField(segments.field, segments.values[index]); }
    }

    component SwitchRow: RowLayout {
        id: row
        required property string field
        required property string title
        required property string hint
        property bool forced: false
        Layout.fillWidth: true
        spacing: 16
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2
            StyledText { text: row.title; font.pixelSize: 15; font.weight: Font.Medium }
            Hint { text: row.hint }
        }
        DToggle {
            hideText: true
            enabled: !root.locked && !row.forced
            checked: row.forced || root.config[row.field]
            Accessible.name: row.title
            Accessible.description: row.hint
            onToggled: checked => root.setField(row.field, checked)
        }
    }

    component GroupCard: Rectangle {
        id: card
        property string icon: ""
        property string heading: ""
        default property alias content: body.data
        Layout.fillWidth: true; implicitHeight: body.implicitHeight + 32
        radius: Style.cornerRadiusXL; color: Style.surfaceContainer
        border.width: Style.layerOutlineWidth; border.color: Style.outlineMedium
        Accessible.role: Accessible.Pane; Accessible.name: card.heading

        ColumnLayout {
            id: body
            anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 16
            spacing: 12
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                DIcon { name: card.icon; size: 20; color: Style.primary; Layout.alignment: Qt.AlignVCenter }
                StyledText { Layout.fillWidth: true; text: card.heading; font.pixelSize: 16; font.weight: Style.shiftedFontWeight(Font.DemiBold); color: Style.surfaceText }
            }
        }
    }

    DFlickable {
        id: scroller
        anchors.fill: parent
        clip: true
        fadeEdges: false
        contentWidth: width
        contentHeight: contentColumn.implicitHeight + 2

        ColumnLayout {
            id: contentColumn
            width: scroller.width
            spacing: 14

            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                DIcon { name: root.locked ? "lock" : "info"; size: 16; color: Style.surfaceVariantText; Layout.alignment: Qt.AlignVCenter }
                Hint { text: root.locked ? "会话结束后可编辑" : "仅用于桌面模式" }
                DButton {
                    text: "3K / 60 Hz"; iconName: "desktop_windows"; variant: root.presetActive ? "filled" : "tonal"
                    enabled: !root.locked
                    tooltipText: "逻辑 " + root.presetResolution.replace("x", " × ")
                        + " + 自动缩放 → 实际 2880 × 1800 · GPU 直出 · 60 Hz，应用后返回启动台"
                    Accessible.name: "应用 3K 60 Hz 桌面预设"
                    onClicked: root.applyPreset()
                }
                DButton {
                    text: "恢复默认"; iconName: "restart_alt"; variant: "tonal"
                    enabled: !root.locked && root.dirty; tooltipText: "仅重置本页设置，不会删除任何数据"
                    Accessible.name: "恢复本页默认设置"
                    onClicked: root.resetDefaults()
                }
            }

            GroupCard {
                icon: "monitor"; heading: "显示与图形"

                Label { text: "图形输出" }
                Segments {
                    Layout.fillWidth: true
                    field: "graphics"
                    values: ["panel", "gpu", "direct"]
                    model: ["Wayland 面板", "GPU 加速", "GPU 直出"]
                }
                Label { text: "分辨率（逻辑像素）" }
                Segments {
                    Layout.fillWidth: true
                    field: "resolution"
                    values: root.dimensions
                    model: values.map(dim => dim.replace("x", " × "))
                }
                DTextField {
                    id: dimensionField
                    Layout.fillWidth: true
                    expressive: true
                    enabled: !root.locked
                    leftIconName: "aspect_ratio"
                    Accessible.name: "自定义逻辑分辨率"
                    placeholderText: "自定义逻辑分辨率，例如 1440x900"
                    isError: !/^([1-9][0-9]{2,3})x([1-9][0-9]{2,3})$/.test(text)
                        || Number(text.split("x")[0]) < 320 || Number(text.split("x")[0]) > 7680
                        || Number(text.split("x")[1]) < 200 || Number(text.split("x")[1]) > 4320
                    supportingText: isError ? "请输入宽x高，范围 320x200 至 7680x4320。" : ""
                    onTextEdited: root.setField("resolution", dimensionField.text)
                }
                Binding { target: dimensionField; property: "text"; value: root.config.resolution; restoreMode: Binding.RestoreNone }
                Hint { visible: root.backingSummary !== ""; text: root.backingSummary }

                ColumnLayout {
                    Layout.fillWidth: true; spacing: 6
                    Label { text: "渲染缩放" }
                    Segments {
                        Layout.fillWidth: true
                        field: "renderScale"
                        values: [0, 1, 2, 3, 4]
                        model: ["自动", "1×", "2×", "3×", "4×"]
                    }
                    Hint { text: "自动跟随宿主缩放（当前 " + root.hostScaleText + "×）；1× 按逻辑分辨率直接渲染，更高倍率生成对应 backing 像素（上限 4096×2160）。" }
                }

                ColumnLayout {
                    Layout.fillWidth: true; spacing: 6
                    Label { text: "刷新率" }
                    Segments { Layout.fillWidth: true; field: "refreshHz"; values: root.refreshRates; model: root.refreshLabels }
                    Hint { visible: root.refreshWarning !== ""; text: root.refreshWarning }
                }

                ColumnLayout {
                    Layout.fillWidth: true; spacing: 6
                    Label { text: "窗口标题" }
                    DTextField {
                        id: titleField
                        Layout.fillWidth: true; expressive: true; enabled: !root.titleLocked
                        placeholderText: "Cider macOS Desktop"; leftIconName: "web_asset"; showClearButton: true
                        supportingText: root.graphics === "direct" ? "GPU 直出不使用面板标题。" : ""
                        Accessible.name: "窗口标题"
                        onTextEdited: root.setField("windowTitle", titleField.text)
                        onCleared: root.setField("windowTitle", "")
                    }
                    Binding { target: titleField; property: "text"; value: root.config.windowTitle || ""; restoreMode: Binding.RestoreNone }
                }
            }

            GroupCard {
                icon: "devices"; heading: "宿主连接"
                SwitchRow { field: "audio"; title: "音频"; hint: "通过 Linux 音频后端播放声音。" }
                SwitchRow { field: "network"; title: "共享网络"; hint: "允许客体使用宿主网络与 DNS。重启启动器后关闭。" }
                SwitchRow {
                    field: "wifi"; title: "Wi-Fi 同步"; enabled: root.config.network
                    hint: root.config.network ? "向客体提供当前连接和附近网络列表。" : "请先开启共享网络。"
                }
                SwitchRow {
                    field: "wifiControl"; title: "Wi-Fi 控制"; enabled: root.config.wifi
                    hint: "允许在 macOS 系统设置中开关宿主 Wi-Fi 或切换已保存的网络，可能中断连接。"
                }
                SwitchRow { field: "bluetooth"; title: "蓝牙"; hint: "允许客体连接和断开宿主已配对的蓝牙设备。" }
                SwitchRow { field: "brightness"; title: "屏幕亮度"; hint: "允许客体修改宿主内置屏幕背光。" }
                SwitchRow { field: "battery"; title: "电池"; hint: "同步宿主电量，需要支持电池的设备注册表。" }
            }

            GroupCard {
                icon: "usb"; heading: "USB 接口直通"
                SwitchRow { field: "usbEnumerate"; title: "枚举所有 USB 设备"; hint: "启动时在 macOS 中显示设备和接口信息，读写仍需单独指定接口。" }
                Hint { text: "在宿主运行 scripts/run-macos-desktop.sh --list-usb 查看接口。客体可独占读写指定的空闲接口。" }
                DTextField {
                    id: usbField
                    Layout.fillWidth: true; expressive: true; enabled: !root.locked
                    placeholderText: "总线:设备:接口，留空关闭"; showClearButton: true
                    isError: text.length > 0 && !/^[0-9]{3}:[0-9]{3}:[0-9]{1,3}$/.test(text)
                    supportingText: isError ? "格式示例 001:007:0" : "拔插后请重新核对编号，重启启动器后清空。"
                    Accessible.name: "USB 接口编号"
                    onTextEdited: root.setField("usbInterface", usbField.text)
                    onCleared: root.setField("usbInterface", "")
                }
                Binding { target: usbField; property: "text"; value: root.config.usbInterface; restoreMode: Binding.RestoreNone }
            }

            GroupCard {
                icon: "memory"; heading: "平台与数据"

                ColumnLayout {
                    Layout.fillWidth: true; spacing: 6
                    Label { text: "机型标识" }
                    Segments { Layout.fillWidth: true; field: "profile"; values: root.profileValues; model: root.profileLabels }
                }

                ColumnLayout {
                    Layout.fillWidth: true; spacing: 6
                    Label { text: "自定义种子目录" }
                    DTextField {
                        id: seedField
                        Layout.fillWidth: true; expressive: true; enabled: !root.locked
                        placeholderText: "留空使用默认种子目录"; leftIconName: "folder"; showClearButton: true
                        isError: seedField.text.length > 0 && seedField.text.charAt(0) !== "/"
                        supportingText: isError ? "请输入以 / 开头的绝对路径。"
                            : "需要 identity 和 registry.bin；显式指定机型时还需要 platform。"
                        Accessible.name: "自定义种子目录"
                        onTextEdited: root.setField("seedDir", seedField.text)
                        onCleared: root.setField("seedDir", "")
                    }
                    Binding { target: seedField; property: "text"; value: root.seedDir; restoreMode: Binding.RestoreNone }
                }

                SwitchRow {
                    field: "keepSession"
                    title: "保留会话临时目录"
                    forced: root.config.verbose
                    hint: forced ? "已由「调试」中的详细日志开关启用。"
                        : "保留本次日志和临时文件，可能占用较多空间。重启启动器后关闭。"
                }

                ColumnLayout {
                    Layout.fillWidth: true; spacing: 6
                    Label { text: "运行超时" }
                    Segments { Layout.fillWidth: true; field: "timeoutMinutes"; values: root.timeoutValues; model: root.timeoutLabels }
                }
            }
        }
    }
}
