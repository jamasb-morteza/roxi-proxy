import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property bool reopening: Quickshell.env("ROXI_TEST_REOPEN") === "1"
    property bool observedPublication: false
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    NativeViews.CoreStatus { bridge: coreBridge; width: 480 }
    NativeViews.InstallerHistory { id: saved; bridge: coreBridge; width: 480 }
    NativeHandlers.CoreBridge {
        id: coreBridge
        onPhaseChanged: function(stage) {
            if (!root.reopening && stage === "installed") {
                if (!busy || !installing) return root.fail("publication not observed during operation")
                root.observedPublication = true
                console.log("ROXI_PASS exit at observed signed file publication")
                Qt.quit()
            }
        }
        onCompleted: {
            if (root.reopening) {
                if (report.state !== "installed_unverified" || report.can_install
                    || report.detail !== "START_OR_REPAIR_REQUIRED"
                    || installationOutcome !== "" || coreBridge.install(true))
                    return root.fail("fresh shell incorrectly offers install: " + JSON.stringify(report))
                const record = operationHistory?.records?.[0]
                if (!record || record.kind !== "install" || record.version !== "0.1.0"
                    || !record.phases.some(p => p.stage === "installed")
                    || !["unfinished","failed"].includes(record.outcome))
                    return root.fail("durable history missing or invalid " + JSON.stringify(operationHistory))
                console.log("ROXI_PASS durable history restored " + record.outcome + " phases=" + JSON.stringify(record.phases))
                if (saved.records.length !== 1 || saved.selected.id !== record.id)
                    return root.fail("history view did not select latest record")
                saved.expanded = true
                saved.logViewer.expanded = true
                saved.logViewer.query = "verified files installed"
                if (saved.logViewer.filtered.length !== 1 || saved.logViewer.filtered[0].code !== "installed")
                    return root.fail("restored history search mismatch")
                console.log("ROXI_PASS durable history visible and searchable after reopen: " + record.outcome)
                console.log("ROXI_PASS fresh shell detects installed-unverified and blocks duplicate install")
                Qt.quit()
                return
            }
            if (root.observedPublication) return
            if (operation !== "status" || report.state !== "missing" || !report.can_install)
                return root.fail("unexpected preflight " + JSON.stringify(report))
            Qt.callLater(() => {
                if (!coreBridge.install(true)) root.fail("install launch failed")
            })
        }
    }
    Component.onCompleted: coreBridge.refresh()
    Timer { interval: 90000; running: true; onTriggered: root.fail("deadline") }
}
