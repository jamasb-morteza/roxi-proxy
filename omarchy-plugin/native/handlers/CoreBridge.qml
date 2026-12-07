import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/DiscoverCore.js" as DiscoverCore
import "../actions/InstallCore.js" as InstallCore
import "../dto/BootstrapStatus.js" as BootstrapStatus

Scope {
    id: root
    property url bootstrapUrl: Qt.resolvedUrl("../../bin/roxiproxy-bootstrap")
    property url bundleUrl: Qt.resolvedUrl("../../payload")
    readonly property bool busy: pending || worker.running
    readonly property bool installing: pending && operation === "install"
    property bool pending: false
    property bool started: false
    property string operation: "status"
    property var report: ({ state: "unchecked", core_version: null, can_install: false,
                            consent_required: false, detail: null, installation: null })
    property string installError: ""
    property bool takingLonger: false
    signal completed()
    signal installationCompleted(bool success)

    function finish(result) {
        if (!pending) return
        const wasInstall = operation === "install"
        pending = false
        launchDeadline.stop()
        deadline.stop()
        takingLonger = false
        report = result
        if (wasInstall) {
            installError = result.state === "ready" ? "" : result.detail || "INSTALL_FAILED"
            installationCompleted(result.state === "ready")
            // Re-read authoritative status, even on failure: files may have been installed.
            Qt.callLater(() => root.refresh())
        }
        completed()
    }

    function launch(args, kind) {
        if (busy) return false
        pending = true
        started = false
        operation = kind
        takingLonger = false
        report = { state: kind === "install" ? "installing" : "checking", core_version: null,
                   can_install: false, consent_required: false, detail: null, installation: null }
        if (!args.length) {
            finish(BootstrapStatus.failure("INVALID_BOOTSTRAP_PATH"))
            return false
        }
        launchDeadline.restart()
        deadline.interval = kind === "install" ? 300000 : 40000
        deadline.restart()
        worker.command = args
        worker.running = true
        return true
    }

    function refresh() {
        return launch(DiscoverCore.command(bootstrapUrl, bundleUrl), "status")
    }

    function install(consent) {
        if (busy) return false
        const args = InstallCore.command(bootstrapUrl, bundleUrl, report, consent)
        if (!args.length) return false
        installError = ""
        return launch(args, "install")
    }

    Timer {
        id: launchDeadline
        interval: 2000
        onTriggered: {
            if (root.pending && !root.started) {
                worker.running = false
                root.finish(BootstrapStatus.failure("BOOTSTRAP_UNAVAILABLE"))
            }
        }
    }

    Timer {
        id: deadline
        interval: 40000
        onTriggered: {
            if (!root.pending) return
            if (root.installing) {
                // Never kill a mutating installer due to a UI timeout.
                root.takingLonger = true
            } else {
                if (worker.running) worker.signal(9)
                root.finish(BootstrapStatus.failure("BOOTSTRAP_TIMEOUT"))
            }
        }
    }

    Process {
        id: worker
        stdout: StdioCollector { id: output }
        stderr: StdioCollector {}
        onStarted: {
            root.started = true
            launchDeadline.stop()
        }
        onExited: function(exitCode, exitStatus) {
            if (root.pending)
                root.finish(BootstrapStatus.decode(output.text, exitCode, exitStatus, root.operation === "install"))
        }
    }
}
