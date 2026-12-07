import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property int step: 0
    property string expectedSource: Quickshell.env("ROXI_TEST_SOURCE")
    property bool expectedSuccess: Quickshell.env("ROXI_TEST_SUCCESS") === "1"
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    NativeViews.InstallConsent { id: consentView; bridge: coreBridge; width: 480 }
    NativeHandlers.CoreBridge {
        id: coreBridge
        onInstallationCompleted: function(success) {
            if (root.step !== 1 || success !== root.expectedSuccess)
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
                console.log("ROXI_PASS " + root.expectedSource + " " + JSON.stringify(report))
                Qt.quit()
            }
        }
    }
    Component.onCompleted: coreBridge.refresh()
    Timer { interval: 20000; running: true; onTriggered: root.fail("deadline") }
}
