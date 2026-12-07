import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property int step: 0
    property string action: Quickshell.env("ROXI_TEST_ACTION")
    property string expected: Quickshell.env("ROXI_TEST_OUTCOME")
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    NativeViews.ServiceManagement { id: view; bridge: coreBridge; width: 480 }
    NativeHandlers.CoreBridge {
        id: coreBridge
        onCompleted: {
            if (root.step === 0) {
                if (!report.service) return root.fail("service missing")
                if (root.expected === "blocked") {
                    if (report.service.actions.length || coreBridge.manage(root.action,true))
                        return root.fail("foreign action allowed")
                    console.log("ROXI_PASS blocked")
                    Qt.quit()
                    return
                }
                Qt.callLater(() => {
                    if (coreBridge.manage(root.action,false) || coreBridge.manage("unexpected",true))
                        return root.fail("consent or action bypass")
                    view.confirmation = root.action
                    view.confirmation = ""
                    if (coreBridge.busy) return root.fail("cancel started command")
                    root.step = 1
                    if (!coreBridge.manage(root.action,true) || coreBridge.manage(root.action,true) || coreBridge.refresh())
                        root.fail("serialization failed")
                })
            } else if (root.step === 1 && operation === "service") {
                if (!coreBridge.busy || coreBridge.refresh()) return root.fail("refresh gap")
                root.step = 2
            } else if (root.step === 2 && operation === "status") {
                if (serviceOutcome !== root.expected)
                    return root.fail("unexpected outcome " + serviceOutcome + " " + serviceError)
                console.log("ROXI_PASS " + root.action + " " + serviceOutcome)
                Qt.quit()
            }
        }
    }
    Component.onCompleted: coreBridge.refresh()
    Timer { interval: 20000; running: true; onTriggered: root.fail("deadline") }
}
