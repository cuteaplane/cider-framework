// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import Quickshell
import Quickshell.Io

Scope {
    id: root

    signal navigate(int page, int section)
    function home() { navigate(0, 0); }
    function systems() { navigate(3, 0); }
    function devices() { navigate(4, 0); }
    function environment() { navigate(1, 0); }
    function desktop() { navigate(1, 1); }
    function debug() { navigate(2, 0); }
    signal starting()
    required property var openDesktop
    property string restoreDevice: ""
    property bool restoring: false
    property real screenScale: 1
    property int guestScale: 1
    property var display: ({})
    signal finished()
    readonly property alias config: options
    readonly property alias logs: output
    readonly property bool running: process.running
    property bool installing: false
    property bool stopping: false
    function selectArchitecture(arch) {
        options.shareDir = "";
        options.shareWritable = false;
        options.arch = arch;
        options.profile = arch === "x86_64" ? "MacBookPro16,2" : "";
        options.seedDir = "";
        options.audio = false;
        options.battery = false;
        options.network = false;
        options.graphics = arch === "arm64e" ? "direct" : "panel";
        options.mode = arch === "arm64e" ? "cli" : "desktop";
    }
    function selectSystem(item) {
        if (running) return;
        selectArchitecture(item.arch);
        options.rootDir = item.root;
        options.stateDir = item.state;
        options.mode = item.arch === "x86_64" && item.desktop ? "desktop" : "cli";
        options.command = "/usr/bin/uname -m";
        check();
        home();
    }
    property bool checking: true
    property var issues: []
    property string preview: ""
    property var facts: ({})
    property string lastMode: ""
    property string logDir: ""
    property string resultText: ""
    property double startedAt: 0
    property string elapsedText: "00:00:00"

    function updateElapsed() {
        const seconds = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
        elapsedText = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
            .map(n => String(n).padStart(2, "0")).join(":");
    }

    Timer {
        running: root.running
        interval: 1000
        repeat: true
        onTriggered: root.updateElapsed()
    }
    readonly property bool ready: !checking && !issues.length
    readonly property string statusText: stopping ? "正在停止" : running ? "运行中"
        : checking ? "正在检查" : ready ? "准备就绪" : "待配置"
    readonly property string repo: Quickshell.env("CIDER_UI_REPO")
    readonly property string request: JSON.stringify({
        arch: options.arch, shareDir: options.shareDir, shareWritable: options.shareWritable,
        mode: options.mode, rootDir: options.rootDir, runner: options.runner,
        stateDir: options.stateDir, command: options.command, resolution: options.resolution,
        graphics: options.graphics, audio: options.audio, network: options.network, battery: options.battery,
        refreshHz: options.refreshHz, windowTitle: options.windowTitle, keepSession: options.keepSession,
        timeoutMinutes: options.timeoutMinutes, profile: options.profile, seedDir: options.seedDir,
        components: options.components, verbose: options.verbose, screenScale: root.screenScale,
        renderScale: options.renderScale
    })
    onRequestChanged: check()
    property bool firstCheck: true
    property bool startDesktop: Quickshell.env("CIDER_UI_START_DESKTOP") === "1"
    // Preferences also loads in Component.onCompleted. Defer the explicit
    // desktop selection until all children have restored their saved values.
    Component.onCompleted: Qt.callLater(() => {
        if (startDesktop)
            options.mode = "desktop";
        check();
    })

    QtObject {
        id: options
        property string arch: "x86_64"
        property string libraryDir: ""
        property string shareDir: ""
        property bool shareWritable: false
        property string mode: "desktop"
        property string rootDir: Quickshell.env("CIDER_FULLROOT") || "/tmp/mnt/fullroot"
        property string runner: Quickshell.env("CIDER_BIN")
        property string stateDir: Quickshell.env("CIDER_STATE_DIR") || (Quickshell.env("CIDER_STAGE_DIR") || "/tmp/cider-m3-ws/stage") + "/state"
        property string resolution: "1440x900"
        property int renderScale: 0
        property string graphics: "panel"
        property bool audio: false
        property bool battery: false
        property bool network: false
        property bool dark: Qt.styleHints.colorScheme === Qt.Dark
        property string command: "/usr/bin/uname -m"
        property int refreshHz: 0
        property string windowTitle: Quickshell.env("CIDER_TITLE") || "Cider macOS Desktop"
        property bool keepSession: false
        property bool verbose: false
        property int timeoutMinutes: 0
        property string profile: ""
        property string seedDir: ""
        property var components: ({})
    }

    readonly property alias configPath: preferences.path
    readonly property alias configError: preferences.errorText
    Preferences {
        id: preferences
        options: root.config
        path: Quickshell.env("CIDER_UI_CONFIG")
    }

    function check() {
        checking = true;
        preview = "";
        debounce.restart();
    }

    function args(action) {
        return ["python3", "-B", "-u", repo + "/ui/launcher.py", action, request];
    }

    Timer {
        id: debounce
        interval: 180
        onTriggered: {
            if (!probe.running) {
                probe.snapshot = root.request;
                probe.exec(root.args("check"));
            }
        }
    }

    Process {
        id: probe
        property string snapshot
        stdout: StdioCollector { id: result }
        stderr: StdioCollector { id: errorOutput }
        onExited: code => {
            if (snapshot !== root.request) {
                debounce.restart();
                return;
            }
            try {
                const data = JSON.parse(result.text);
                // Recheck the corrected request before allowing automatic launch.
                if (data.defaults && Object.keys(data.defaults).length) {
                    for (const key of ["runner", "components", "stateDir"]) {
                        if (data.defaults[key] !== undefined)
                            options[key] = data.defaults[key];
                    }
                    root.check();
                    return;
                }
                root.issues = data.issues;
                root.restoreDevice = data.restoreDevice;
                root.preview = data.preview;
                root.facts = data.facts;
                root.display = data.display && typeof data.display === "object" ? data.display : ({});
                root.guestScale = Number(data.guestScale) || Number(root.display.scale) || 1;
            } catch (error) {
                root.issues = ["无法检查运行环境：" + (errorOutput.text.trim() || "退出码 " + code)];
                root.facts = {};
                root.restoreDevice = "";
            }
            root.checking = false;
            if (root.firstCheck && !root.startDesktop) {
                if (Quickshell.env("CIDER_UI_PAGE") === "devices")
                    root.devices();
                else if (Quickshell.env("CIDER_UI_PAGE") === "systems" ||
                         (!root.ready && !root.restoreDevice && root.facts.guest === "未识别"))
                    root.systems();
            }
            root.firstCheck = false;
            if (root.startDesktop) {
                root.startDesktop = false;
                if (!root.configError && options.mode === "desktop" && (root.ready || root.restoreDevice))
                    root.start();
                else
                    root.environment();
            }
        }
    }

    ListModel { id: output }

    function log(line, kind) {
        if (output.count >= 2000)
            output.remove(0, 100);
        output.append({line: line, kind: kind});
    }

    function start() {
        if (running || installing || checking || (!ready && !restoreDevice))
            return;
        output.clear();
        lastMode = options.mode;
        logDir = "";
        startedAt = Date.now();
        updateElapsed();
        starting();
        debug();
        restoring = !ready;
        if (restoring) {
            resultText = "正在准备桌面";
            log("只读挂载与准备环境：" + restoreDevice, "info");
            process.exec(args("restore"));
        } else {
            run();
        }
    }

    function run() {
        if (lastMode === "desktop" && !openDesktop()) {
            resultText = "无法创建桌面窗口";
            finished();
            check();
            return;
        }
        resultText = "运行中";
        log("$ " + preview, "info");
        process.exec(args("run"));
    }

    function stop() {
        if (running && !stopping) {
            stopping = true;
            resultText = "正在停止";
            process.signal(15);
        }
    }

    Process {
        id: process
        stdout: SplitParser {
            onRead: data => {
                // Only the desktop script reports the temporary session directory.
                if (root.lastMode === "desktop" && !root.logDir && data.startsWith("session=/"))
                    root.logDir = data.slice(8) + "/logs";
                root.log(data, "out");
            }
        }
        stderr: SplitParser { onRead: data => root.log(data, "err") }
        onExited: (code, status) => {
            root.updateElapsed();
            if (root.restoring) {
                root.restoring = false;
                if (!code && !status && !root.stopping) {
                    root.run();
                    return;
                }
            }
            root.resultText = root.stopping ? "已停止" : "已退出 · " + code;
            if (!options.keepSession && !options.verbose)
                root.logDir = "";
            root.log(root.stopping ? "会话已停止" : "会话已结束 · 退出码 " + code,
                     root.stopping || (!code && !status) ? "info" : "failure");
            root.stopping = false;
            root.finished();
            root.check();
        }
    }
}
