// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtCore
import Quickshell
import Quickshell.Io

FileView {
    id: file
    required property var options
    property string errorText: ""
    property bool active: false
    property bool missing: false
    blockLoading: true
    blockWrites: true
    atomicWrites: true
    printErrors: false

    // Explicit allowlist: never restore command arguments or session permissions.
    readonly property var preferences: ({
        mode: options.mode, arch: options.arch, dark: options.dark,
        libraryDir: options.libraryDir,
        rootDir: options.rootDir, runner: options.runner, stateDir: options.stateDir,
        graphics: options.graphics, resolution: options.resolution, renderScale: options.renderScale,
        refreshHz: options.refreshHz,
        windowTitle: options.windowTitle, audio: options.audio, battery: options.battery,
        profile: options.profile, seedDir: options.seedDir, timeoutMinutes: options.timeoutMinutes,
        components: options.components
    })
    onPreferencesChanged: if (active) save()
    function save() {
        setText(JSON.stringify(preferences, null, 2) + "\n");
    }
    onSaved: errorText = ""
    onSaveFailed: errorText = "无法保存配置，请检查文件权限和磁盘空间：" + path
    onLoadFailed: error => { missing = error === FileViewError.FileNotFound; }

    // Only instantiate Qt's INI reader for a one-time import, never for writes.
    readonly property Component importer: Component {
        Settings {
            location: "file://" + Quickshell.env("CIDER_UI_IMPORT").split("/").map(encodeURIComponent).join("/")
        }
    }
    function importPrevious() {
        const data = {};
        if (!Quickshell.env("CIDER_UI_IMPORT"))
            return data;
        const previous = importer.createObject(file);
        for (const key of Object.keys(preferences)) {
            const value = previous.value(key);
            if (value === undefined)
                continue;
            if (typeof preferences[key] === "boolean")
                data[key] = value === true || value === "true" || value === "1";
            else if (typeof preferences[key] === "number")
                data[key] = Number(value);
            else if (key === "components" && typeof value === "string")
                data[key] = JSON.parse(value);
            else
                data[key] = value;
        }
        previous.destroy();
        return data;
    }

    Component.onCompleted: {
        const contents = text();
        try {
            const data = missing ? importPrevious() : JSON.parse(contents);
            if (!data || typeof data !== "object" || Array.isArray(data))
                throw new Error("顶层必须是 JSON 对象");
            const keys = Object.keys(preferences);
            for (const key of Object.keys(data)) {
                const value = data[key];
                if (!keys.includes(key) || typeof value !== typeof preferences[key]
                    || (typeof value === "number" && !Number.isInteger(value))
                    || (key === "components" && (!value || Array.isArray(value)
                        || Object.values(value).some(path => typeof path !== "string"))))
                    throw new Error("无效配置项：" + key);
            }
            const oldDefault = Quickshell.env("CIDER_UI_OLD_DEFAULT");
            const migrateRunner = oldDefault && data.runner === oldDefault && data.runner !== options.runner;
            for (const key of Object.keys(data)) {
                if (key !== "runner" || !migrateRunner)
                    options[key] = data[key];
            }
            if (migrateRunner)
                save();
        } catch (error) {
            errorText = "配置读取失败，已暂停保存。请修正后重启：" + path + "（" + error.message + "）";
            return;
        }
        active = true;
        if (missing)
            save();
    }
}
