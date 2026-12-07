import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property int step: 0
    property string expectedSource: Quickshell.env("ROXI_TEST_SOURCE")
    property var observed: []
    property var observedTransfers: []
    property bool hiddenDuringInstall: false
    property bool expectedSuccess: Quickshell.env("ROXI_TEST_SUCCESS") === "1"
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    NativeViews.InstallationProgress { id: progressView; bridge: coreBridge; width: 480 }
    NativeViews.InstallConsent { id: consentView; bridge: coreBridge; width: 480 }
    NativeHandlers.CoreBridge {
        id: coreBridge
        onTransferChangedSample: {
            const t=coreBridge.transfer
            root.observedTransfers = root.observedTransfers.concat([t.file + ":" + t.received])
            if (t.total === null ? progressView.determinate || progressView.transferSummary.includes("ETA")
                : !progressView.determinate || Math.abs(progressView.transferFraction-t.received/t.total)>0.0001)
                root.fail("incorrect transfer presentation " + JSON.stringify(t))
        }
        onPhaseChanged: function(stage) {
            root.observed = root.observed.concat([stage])
            if (stage === "verifying") {
                progressView.visible = false
                root.hiddenDuringInstall = true
                if (!coreBridge.busy || !coreBridge.installing || coreBridge.refresh())
                    root.fail("hidden view interrupted operation")
            }
            if (stage === "starting_service") progressView.visible = true
        }
        onInstallationCompleted: function(success) {
            if (root.step !== 1 || success !== root.expectedSuccess || !coreBridge.busy || coreBridge.refresh())
                root.fail("unexpected installation result")
            else root.step = 2
        }
        onCompleted: {
            if (root.step === 0) {
                if (report.state !== "missing" || !report.can_install
                    || report.installation?.source !== root.expectedSource)
                    return root.fail("invalid preflight " + JSON.stringify(report))
                Qt.callLater(() => {
                    if (!consentView.eligible || coreBridge.install(false))
                        return root.fail("consent bypass")
                    consentView.confirming = true
                    consentView.confirming = false
                    if (coreBridge.busy) return root.fail("cancel started install")
                    root.step = 1
                    if (!coreBridge.install(true) || coreBridge.install(true) || coreBridge.refresh())
                        root.fail("install launch or serialization")
                })
            } else if (root.step === 2 && operation === "status") {
                if (root.expectedSuccess ? report.state !== "ready" || !!installError
                    : report.state !== "installed_unverified" || installError !== "SERVICE_NOT_READY")
                    return root.fail("post-install observation " + JSON.stringify(report) + installError)
                if (consentView.eligible || coreBridge.install(true))
                    return root.fail("duplicate installation eligible")
                const expected = ["discovering", root.expectedSource === "bundled" ? "bundled_payload" : "downloading",
                    "verifying", "installing", "installed", "starting_service"]
                if (root.expectedSuccess) expected.push("enabling_service", "service_ready")
                if (JSON.stringify(root.observed) !== JSON.stringify(expected) || !root.hiddenDuringInstall
                    || installationOutcome !== (root.expectedSuccess ? "ready" : "failed"))
                    return root.fail("invalid progress " + JSON.stringify(root.observed) + " " + installationOutcome)
                const transfers = root.expectedSource === "online" ? [
                    "release.json:0","release.json:512","release.json:1024",
                    "release.sig:0","release.sig:128",
                    "roxiproxy:0","roxiproxy:2048","roxiproxy:4096",
                    "roxiproxy-daemon:0","roxiproxy-daemon:1024","roxiproxy-daemon:2048"] : []
                if (JSON.stringify(root.observedTransfers) !== JSON.stringify(transfers))
                    return root.fail("unexpected transfer samples " + JSON.stringify(root.observedTransfers))
                const expectedLogs = ["INSTALL_CONSENT_ACCEPTED", ...expected]
                if (root.expectedSuccess) expectedLogs.push("INSTALL_RESULT_RECHECK_REQUIRED", "IPC_READINESS_CONFIRMED")
                else expectedLogs.push("SERVICE_NOT_READY", "STATUS_RECHECK_COMPLETE")
                if (JSON.stringify(installationLogs.map(e => e.code)) !== JSON.stringify(expectedLogs)
                    || installationElapsed < 0 || progressView.determinate)
                    return root.fail("unexpected diagnostic log " + JSON.stringify(installationLogs))
                if (progressView.completed !== (root.expectedSuccess ? 7 : 4))
                    return root.fail("incorrect completed stage count " + progressView.completed)
                progressView.logViewer.expanded = true
                progressView.logViewer.following = false
                progressView.logViewer.severity = root.expectedSuccess ? "success" : "error"
                if (progressView.logViewer.filtered.length !== 1)
                    return root.fail("severity filter")
                progressView.logViewer.query = root.expectedSuccess ? "readiness" : "service_not_ready"
                if (progressView.logViewer.filtered.length !== 1 || progressView.logViewer.diagnosticText.includes("arbitrary stderr"))
                    return root.fail("search or log redaction")
                progressView.logViewer.query = "no-matching-diagnostic"
                if (progressView.logViewer.filtered.length !== 0 || progressView.logViewer.following)
                    return root.fail("empty filter or paused follow")
                console.log("ROXI_PASS stages " + JSON.stringify(root.observed) + " " + root.expectedSource + " " + JSON.stringify(report))
                Qt.quit()
            }
        }
    }
    Component.onCompleted: coreBridge.refresh()
    Timer { interval: 20000; running: true; onTriggered: root.fail("deadline") }
}
