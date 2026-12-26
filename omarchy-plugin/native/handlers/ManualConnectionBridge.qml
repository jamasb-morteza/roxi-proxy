import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/CreateManualConnection.js" as Action
import "../dto/ManualConnection.js" as DTO

Scope {
    id: root
    property string home: Quickshell.env("HOME") ?? ""
    property bool allowed: false
    property bool pending: false
    readonly property bool busy: pending || worker.running
    property string operation: ""
    property string payload: ""
    property string reviewedPayload: ""
    property var expectedPreview: null
    property var preview: null
    property var receipt: null
    property string error: ""
    property string notice: ""
    property bool reviewBlocked: false
    readonly property bool canCreate: allowed && !busy && !reviewBlocked && !!preview && reviewedPayload.length > 0
    signal completed()
    signal clearSecrets()

    onAllowedChanged: if (!allowed) {
        if (pending) {
            const uncertain = operation === "create"
            pending = false
            startDeadline.stop()
            deadline.stop()
            worker.running = false
            if (uncertain) {
                notice = "unconfirmed"
                reviewBlocked = true
            }
        }
        payload = ""
        reviewedPayload = ""
        expectedPreview = null
        preview = null
        receipt = null
        if (!reviewBlocked) notice = ""
        error = ""
        clearSecrets()
    }

    function invalidate() {
        preview = null
        reviewedPayload = ""
        receipt = null
        if (!busy) {
            error = ""
            notice = ""
        }
    }

    function previewConnection(form) {
        if (!allowed || busy || reviewBlocked) return false
        invalidate()
        const built = DTO.buildPayload(form)
        if (built.error) {
            error = built.error
            return false
        }
        return launch("preview", built.payload, null)
    }

    function createConnection(form, consent) {
        if (!canCreate || consent !== true) return false
        const built = DTO.buildPayload(form)
        if (built.error || built.payload !== reviewedPayload) {
            error = built.error || "PROFILE_CONFLICT"
            return false
        }
        return launch("create", reviewedPayload, preview)
    }

    function launch(op, body, expected) {
        const argv = Action.command(home, op, expected?.review_token, op === "create")
        if (!argv.length) return false
        operation = op
        payload = body
        expectedPreview = expected
        error = ""
        receipt = null
        notice = op === "create" ? "requesting" : ""
        pending = true
        worker.command = argv
        worker.stdinEnabled = true
        startDeadline.start()
        deadline.start()
        worker.running = true
        return true
    }

    function finish(result) {
        if (!pending) return
        startDeadline.stop()
        deadline.stop()
        pending = false
        if (operation === "preview") {
            preview = allowed && !result.error ? result.data : null
            reviewedPayload = preview ? payload : ""
            error = allowed ? (result.error || "") : ""
        } else {
            receipt = allowed && !result.error ? result.data : null
            notice = receipt ? "committed" : (result.uncertain ? "unconfirmed" : "")
            if (receipt) {
                preview = null
                reviewedPayload = ""
                clearSecrets()
            }
            if (result.uncertain) reviewBlocked = true
            error = allowed ? (result.error || "") : ""
        }
        payload = ""
        expectedPreview = null
        completed()
    }

    function acknowledgeProfileRefresh(success) {
        if (!reviewBlocked) return false
        if (!success) {
            error = "PROFILE_REFRESH_FAILED"
            return false
        }
        reviewBlocked = false
        notice = ""
        error = ""
        preview = null
        reviewedPayload = ""
        receipt = null
        clearSecrets()
        return true
    }

    Timer {
        id: startDeadline
        interval: 2000
        onTriggered: {
            worker.running = false
            root.finish({ error: "MANUAL_CLI_UNAVAILABLE", uncertain: root.operation === "create" })
        }
    }

    Timer {
        id: deadline
        interval: 20000
        onTriggered: {
            if (worker.running) worker.signal(9)
            root.finish({ error: "MANUAL_TIMEOUT", uncertain: root.operation === "create" })
        }
    }

    Process {
        id: worker
        stdout: StdioCollector { id: output }
        onStarted: {
            startDeadline.stop()
            if (root.pending) {
                write(root.payload)
                stdinEnabled = false
            }
        }
        onExited: function(code, status) {
            if (!root.pending) return
            if (root.operation === "preview") {
                root.finish(DTO.decodePreview(output.text, code, status))
            } else {
                const decoded = DTO.decodeReceipt(output.text, code, status, root.expectedPreview)
                if (decoded.error && ["MANUAL_PROCESS_FAILED", "MANUAL_TIMEOUT", "INVALID_RESPONSE"].includes(decoded.error)) {
                    decoded.uncertain = true
                }
                root.finish(decoded)
            }
        }
    }
}
