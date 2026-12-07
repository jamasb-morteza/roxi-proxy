import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property int step: 0
    property string action: Quickshell.env("ROXI_TEST_ACTION")
    property string target: Quickshell.env("ROXI_TEST_TARGET")
    property string expected: Quickshell.env("ROXI_TEST_OUTCOME")
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    NativeViews.CoreMaintenance { id: view; bridge: coreBridge; width: 480 }
    NativeHandlers.CoreBridge {
        id: coreBridge
        onCompleted: {
            if (root.step === 0) {
                if (root.expected === "blocked") {
                    if (view.options.length || coreBridge.maintain(root.action,root.target,true))
                        return root.fail("blocked action allowed")
                    console.log("ROXI_PASS blocked");Qt.quit();return
                }
                Qt.callLater(() => {
                    if (!view.options.some(row => row.action === root.action && row.version === root.target)
                        || coreBridge.maintain(root.action,root.target,false)
                        || coreBridge.maintain(root.action,"9.9.9",true))
                        return root.fail("consent or version bypass")
                    root.step=1
                    if (!coreBridge.maintain(root.action,root.target,true)
                        || coreBridge.maintain(root.action,root.target,true) || coreBridge.refresh())
                        root.fail("serialization failed")
                })
            } else if (root.step === 1 && operation === "maintenance") {
                if (!coreBridge.busy || coreBridge.refresh()) return root.fail("refresh gap")
                root.step=2
            } else if (root.step === 2 && operation === "status") {
                if (maintenanceOutcome !== root.expected)
                    return root.fail("unexpected outcome " + maintenanceOutcome + " " + maintenanceError)
                if (maintenanceLogs.length < 2 || maintenanceLogs[0].code !== "MAINTENANCE_CONSENT_ACCEPTED" || maintenanceElapsed < 0)
                    return root.fail("maintenance diagnostics missing")
                const last = maintenanceLogs[maintenanceLogs.length-1]
                const expectedCode = root.expected === "confirmed" ? "MAINTENANCE_CONFIRMED"
                    : root.expected === "unverified" ? "MAINTENANCE_UNVERIFIED" : "STATUS_RECHECK_COMPLETE"
                if (last.code !== expectedCode)
                    return root.fail("unexpected maintenance diagnostics " + JSON.stringify(maintenanceLogs))
                console.log("ROXI_PASS " + root.action + " " + maintenanceOutcome)
                Qt.quit()
            }
        }
    }
    Component.onCompleted: coreBridge.refresh()
    Timer { interval: 20000; running: true; onTriggered: root.fail("deadline") }
}
