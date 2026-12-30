import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/MigrateLegacy.js" as Action
import "../dto/LegacyMigration.js" as DTO

Scope {
    id: root
    property string home: Quickshell.env("HOME") ?? ""
    property bool allowed: false
    property string legacyDir: ""
    property bool pending: false
    readonly property bool busy: pending || worker.running
    property string operation: ""
    property string reviewedLegacyDir: ""
    property var expectedPreview: null
    property var preview: null
    property var receipt: null
    property string error: ""
    property string notice: ""
    property bool reviewBlocked: false
    readonly property bool canApply: allowed && !busy && !reviewBlocked && !!preview && preview.can_apply === true
    signal completed()

    onAllowedChanged: if (!allowed) {
        if (pending) {
            const uncertain = operation === "apply"
            pending = false
            startDeadline.stop()
            deadline.stop()
            worker.running = false
            if (uncertain) {
                notice = "unconfirmed"
                reviewBlocked = true
            }
        }
        reviewedLegacyDir = ""
        expectedPreview = null
        preview = null
        receipt = null
        if (!reviewBlocked) notice = ""
        error = ""
    }

    function invalidate() {
        preview = null
        reviewedLegacyDir = ""
        receipt = null
        if (!busy) {
            error = ""
            notice = ""
        }
    }

    function previewMigration(dirOverride) {
        if (!allowed || busy || reviewBlocked) return false
        invalidate()
        const target = dirOverride !== undefined ? String(dirOverride ?? "") : legacyDir
        if (!Action.validLegacyDir(target)) {
            error = "INVALID_LEGACY_DIR"
            return false
        }
        return launch("preview", target, null)
    }

    function applyMigration(dirOverride, consent) {
        if (!canApply || consent !== true) return false
        const target = dirOverride !== undefined ? String(dirOverride ?? "") : legacyDir
        if (!Action.validLegacyDir(target) || target !== reviewedLegacyDir) {
            error = "PROFILE_CONFLICT"
            return false
        }
        return launch("apply", reviewedLegacyDir, preview)
    }

    function launch(op, targetDir, expected) {
        const argv = Action.command(home, op, targetDir, expected?.review_token, op === "apply")
        if (!argv.length) return false
        operation = op
        reviewedLegacyDir = targetDir
        expectedPreview = expected
        error = ""
        receipt = null
        notice = op === "apply" ? "requesting" : ""
        pending = true
        worker.command = argv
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
            if (!preview) reviewedLegacyDir = ""
            error = allowed ? (result.error || "") : ""
        } else {
            receipt = allowed && !result.error ? result.data : null
            notice = receipt ? "committed" : (result.uncertain ? "unconfirmed" : "")
            if (receipt) {
                preview = null
                reviewedLegacyDir = ""
            }
            if (result.uncertain) reviewBlocked = true
            error = allowed ? (result.error || "") : ""
        }
        expectedPreview = null
        completed()
    }

    function acknowledgeRefresh(success) {
        if (!reviewBlocked) return false
        if (!success) {
            error = "PROFILE_REFRESH_FAILED"
            return false
        }
        reviewBlocked = false
        notice = ""
        error = ""
        preview = null
        reviewedLegacyDir = ""
        receipt = null
        return true
    }

    Timer {
        id: startDeadline
        interval: 2000
        onTriggered: {
            worker.running = false
            root.finish({ error: "MIGRATION_CLI_UNAVAILABLE", uncertain: root.operation === "apply" })
        }
    }

    Timer {
        id: deadline
        interval: 30000
        onTriggered: {
            if (worker.running) worker.signal(9)
            root.finish({ error: "MIGRATION_TIMEOUT", uncertain: root.operation === "apply" })
        }
    }

    Process {
        id: worker
        stdout: StdioCollector { id: output }
        onStarted: {
            startDeadline.stop()
        }
        onExited: function(code, status) {
            if (!root.pending) return
            if (root.operation === "preview") {
                root.finish(DTO.decodePreview(output.text, code, status))
            } else {
                const decoded = DTO.decodeReceipt(output.text, code, status, root.expectedPreview)
                if (decoded.error && ["MIGRATION_PROCESS_FAILED", "MIGRATION_TIMEOUT", "INVALID_RESPONSE"].includes(decoded.error)) {
                    decoded.uncertain = true
                }
                root.finish(decoded)
            }
        }
    }
}
