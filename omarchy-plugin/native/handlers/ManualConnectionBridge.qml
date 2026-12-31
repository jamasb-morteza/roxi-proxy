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
    property var pendingFormAfterDiscover: null
    property var expectedPreview: null
    property var preview: null
    property var receipt: null
    property var discoveredHostKey: null
    property string error: ""
    property string notice: ""
    property bool reviewBlocked: false
    readonly property bool pickingKeyFile: keyPickerProc.running
    readonly property bool canCreate: allowed && !busy && !reviewBlocked && !!preview && reviewedPayload.length > 0
    readonly property string portalPickerScript: {
        const url = String(Qt.resolvedUrl("../actions/pick_file_portal.py"))
        return url.startsWith("file:///") ? decodeURIComponent(url.slice(7)) : ""
    }
    signal completed()
    signal hostKeyDiscovered(var discovery)
    signal beforeKeyFilePick()
    signal afterKeyFilePick()
    signal keyFilePicked(string path)
    signal keyFilePickerError(string code)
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
        pendingFormAfterDiscover = null
        expectedPreview = null
        preview = null
        receipt = null
        discoveredHostKey = null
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

    function pickSshKeyFile(title) {
        if (!allowed || busy || keyPickerProc.running) return false
        const startDir = home ? (home.replace(/\/$/, "") + "/.ssh") : ""
        beforeKeyFilePick()
        const cmd = portalPickerScript
            ? ["/usr/bin/python3", portalPickerScript, "--title", String(title || "Choose SSH key file"), "--start-dir", startDir]
            : ["/usr/bin/omarchy-file-select", "--title", String(title || "Choose SSH key file")]
        keyPickerProc.command = cmd
        keyPickerProc.running = true
        return true
    }

    function discoverHostKey(host, port, followUpForm) {
        if (!allowed || busy || reviewBlocked) return false
        const argv = Action.discoverHostKeyCommand(home, host, port)
        if (!argv.length) {
            error = "INVALID_HOST"
            return false
        }
        pendingFormAfterDiscover = followUpForm || null
        operation = "discover_ssh_host_key"
        payload = ""
        expectedPreview = null
        error = ""
        notice = "discovering_host_key"
        pending = true
        worker.command = argv
        worker.stdinEnabled = false
        startDeadline.start()
        deadline.start()
        worker.running = true
        return true
    }

    function previewConnection(form) {
        if (!allowed || busy || reviewBlocked) return false
        invalidate()
        // For non-technical users: auto-discover SSH server key if left blank.
        if (form && form.engine === "openssh" && !DTO.normalizeSshHostKey(form.sshHostKey)) {
            if (!String(form.host ?? "").trim()) {
                error = "INVALID_HOST"
                return false
            }
            return discoverHostKey(form.host, form.port, form)
        }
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
        if (operation === "discover_ssh_host_key") {
            const followUp = pendingFormAfterDiscover
            pendingFormAfterDiscover = null
            if (allowed && !result.error) {
                discoveredHostKey = result.data
                error = ""
                notice = ""
                hostKeyDiscovered(result.data)
                if (followUp) {
                    const updated = Object.assign({}, followUp, { sshHostKey: result.data.host_key })
                    const built = DTO.buildPayload(updated)
                    if (!built.error) {
                        launch("preview", built.payload, null)
                        return
                    }
                    error = built.error
                }
            } else {
                error = allowed ? (result.error || "SSH_DISCOVER_FAILED") : ""
                notice = ""
            }
            completed()
            return
        }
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
                discoveredHostKey = null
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
        discoveredHostKey = null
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
            if (root.pending && root.operation !== "discover_ssh_host_key") {
                write(root.payload)
                stdinEnabled = false
            }
        }
        onExited: function(code, status) {
            if (!root.pending) return
            if (root.operation === "discover_ssh_host_key") {
                root.finish(DTO.decodeHostKeyDiscovery(output.text, code, status))
            } else if (root.operation === "preview") {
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

    Process {
        id: keyPickerProc
        stdout: StdioCollector { id: keyPickerOut; waitForEnd: true }
        onExited: function(code, status) {
            const picked = (status === 0 && code === 0)
                ? String(keyPickerOut.text || "").trim().split("\n")[0].trim()
                : ""
            if (picked) {
                root.keyFilePicked(picked)
            } else if (status !== 0 || (code !== 0 && code !== 1)) {
                root.error = "SSH_PICKER_FAILED"
                root.keyFilePickerError("SSH_PICKER_FAILED")
            }
            root.afterKeyFilePick()
        }
    }
}
