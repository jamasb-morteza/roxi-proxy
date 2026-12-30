import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/ManageRouteRules.js" as Action
import "../dto/RouteRules.js" as DTO

Scope {
    id: root
    property string home: Quickshell.env("HOME") ?? ""
    property bool allowed: false
    property bool pending: false
    readonly property bool busy: pending || worker.running
    property string operation: ""
    property var snapshot: null
    property var decision: null
    property string error: ""
    property string notice: ""
    signal completed()

    onAllowedChanged: if (!allowed) {
        if (pending) {
            pending = false
            startDeadline.stop()
            deadline.stop()
            worker.running = false
        }
        snapshot = null
        decision = null
        error = ""
        notice = ""
    }

    function launch(op, params) {
        if (!allowed || busy) return false
        const argv = Action.command(home, op, params)
        if (!argv.length) {
            error = op === "init" || op === "set" || op === "add" || op === "remove"
                ? "INVALID_RULE_INPUT" : "RULES_CLI_UNAVAILABLE"
            return false
        }
        operation = op
        error = ""
        notice = ""
        if (op === "evaluate") decision = null
        pending = true
        worker.command = argv
        startDeadline.start()
        deadline.start()
        worker.running = true
        return true
    }

    function load() {
        return launch("show", {})
    }

    function initialize(consent) {
        if (consent !== true) return false
        return launch("init", { consent: true })
    }

    function saveSettings(mode, localBypass, iranBypass, dnsStrategy, consent) {
        if (!snapshot || consent !== true) return false
        return launch("set", {
            expectedRevision: snapshot.settings.revision,
            mode: mode,
            localBypass: localBypass,
            iranBypass: iranBypass,
            dnsStrategy: dnsStrategy,
            consent: true
        })
    }

    function addRule(scope, action, matcher, priority, consent) {
        if (!snapshot || consent !== true) return false
        return launch("add", {
            expectedRevision: snapshot.settings.revision,
            scope: scope,
            action: action,
            matcher: matcher,
            priority: priority,
            consent: true
        })
    }

    function removeRule(ruleId, consent) {
        if (!snapshot || consent !== true) return false
        return launch("remove", {
            expectedRevision: snapshot.settings.revision,
            ruleId: ruleId,
            consent: true
        })
    }

    function evaluate(target, isIp, isDns, isUdp) {
        return launch("evaluate", {
            target: target,
            isIp: isIp === true,
            isDns: isDns === true,
            isUdp: isUdp === true
        })
    }

    function finish(result) {
        if (!pending) return
        startDeadline.stop()
        deadline.stop()
        pending = false
        const op = operation
        operation = ""
        if (!allowed) {
            completed()
            return
        }
        if (result.error) {
            error = result.error
        } else if (op === "init") {
            notice = "initialized"
            completed()
            Qt.callLater(() => root.load())
            return
        } else if (op === "evaluate") {
            decision = result.data
        } else {
            snapshot = result.data
            if (op === "set") notice = "settings_saved"
            else if (op === "add") notice = "rule_added"
            else if (op === "remove") notice = "rule_removed"
        }
        completed()
    }

    Timer {
        id: startDeadline
        interval: 2000
        onTriggered: {
            worker.running = false
            root.finish({ error: "RULES_CLI_UNAVAILABLE" })
        }
    }

    Timer {
        id: deadline
        interval: 15000
        onTriggered: {
            if (worker.running) worker.signal(9)
            root.finish({ error: "RULES_TIMEOUT" })
        }
    }

    Process {
        id: worker
        stdout: StdioCollector { id: output }
        onStarted: startDeadline.stop()
        onExited: function(code, status) {
            if (!root.pending) return
            if (root.operation === "init") {
                root.finish(DTO.decodeInitialized(output.text, code, status))
            } else if (root.operation === "evaluate") {
                root.finish(DTO.decodeDecision(output.text, code, status))
            } else {
                root.finish(DTO.decodeSnapshot(output.text, code, status))
            }
        }
    }
}
