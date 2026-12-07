import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/DiscoverCore.js" as DiscoverCore
import "../dto/BootstrapStatus.js" as BootstrapStatus

Scope {
    id: root
    // Release packaging supplies this exact executable, never search PATH or invoke a shell.
    property url bootstrapUrl: Qt.resolvedUrl("../../bin/roxiproxy-bootstrap")
    readonly property bool busy: pending || worker.running
    property bool pending: false
    property bool started: false
    property var report: ({ state: "unchecked", core_version: null, can_install: false,
                            consent_required: false, detail: null })
    signal completed()

    function finish(result) {
        if (!pending) return
        pending = false
        launchDeadline.stop()
        deadline.stop()
        report = result
        completed()
    }

    function refresh() {
        if (busy) return false
        const args = DiscoverCore.command(bootstrapUrl)
        pending = true
        started = false
        report = { state: "checking", core_version: null, can_install: false,
                   consent_required: false, detail: null }
        if (!args.length) {
            finish(BootstrapStatus.failure("INVALID_BOOTSTRAP_PATH"))
            return false
        }
        launchDeadline.restart()
        deadline.restart()
        worker.command = args
        worker.running = true
        return true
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
            if (root.pending) {
                // This worker only runs the read-only status command.
                if (worker.running) worker.signal(9)
                root.finish(BootstrapStatus.failure("BOOTSTRAP_TIMEOUT"))
            }
        }
    }

    Process {
        id: worker
        stdout: StdioCollector { id: output }
        // Never expose arbitrary stderr text to the UI.
        stderr: StdioCollector {}
        onStarted: {
            root.started = true
            launchDeadline.stop()
        }
        onExited: function(exitCode, exitStatus) {
            if (root.pending) root.finish(BootstrapStatus.decode(output.text, exitCode, exitStatus))
        }
    }
}
