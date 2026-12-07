import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property int step: 0
    property var stages: []
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    NativeViews.CoreStatus { bridge: coreBridge; width: 480 }
    NativeHandlers.CoreBridge {
        id: coreBridge
        onPhaseChanged: stage => root.stages = root.stages.concat([stage])
        onInstallationCompleted: function(success) {
            if (root.step !== 1 || success || !coreBridge.busy)
                return root.fail("isolated manager should be unavailable")
            root.step = 2
        }
        onCompleted: {
            if (root.step === 0) {
                if (report.state !== "missing" || !report.can_install || report.installation?.source !== "bundled")
                    return root.fail("unexpected real preflight " + JSON.stringify(report))
                Qt.callLater(() => {
                    if (coreBridge.install(false)) return root.fail("consent bypass")
                    root.step = 1
                    if (!coreBridge.install(true)) root.fail("install not launched")
                })
            } else if (root.step === 2 && operation === "status") {
                const expected = ["discovering","bundled_payload","verifying","installing","installed","starting_service"]
                if (report.state !== "installed_unverified" || installationOutcome !== "failed"
                    || !installError || JSON.stringify(root.stages) !== JSON.stringify(expected)
                    || coreBridge.install(true))
                    return root.fail("unexpected final result " + JSON.stringify(report) + " " + installError + " " + JSON.stringify(root.stages))
                const record = operationHistory?.records?.[0]
                if (!record || record.kind !== "install" || record.outcome !== "failed" || record.error_code !== installError
                    || JSON.stringify(record.phases.map(p => p.stage)) !== JSON.stringify(expected))
                    return root.fail("actual durable history mismatch " + JSON.stringify(operationHistory))
                console.log("ROXI_PASS real install phases=" + JSON.stringify(root.stages) + " error=" + installError + " state=" + report.state)
                Qt.quit()
            }
        }
    }
    Component.onCompleted: coreBridge.refresh()
    Timer { interval: 90000; running: true; onTriggered: root.fail("deadline") }
}
