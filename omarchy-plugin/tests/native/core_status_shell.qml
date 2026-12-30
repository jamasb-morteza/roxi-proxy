import QtQuick
import QtQuick.Window
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property real collapsedHeight: 0
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    function require(condition, message) { if (!condition) throw new Error(message) }

    NativeHandlers.CoreBridge {
        id: coreBridge
        onCompleted: {
            if (report.state !== "ready") return root.fail("unexpected state: " + JSON.stringify(report))
            checkCollapsed.start()
        }
    }

    Timer {
        id: checkCollapsed
        interval: 150
        onTriggered: {
            try {
                require(statusView.advancedExpanded === false, "advanced collapsed by default")
                root.collapsedHeight = statusView.implicitHeight
                require(root.collapsedHeight > 0 && root.collapsedHeight < 360, "compact CoreStatus height: " + root.collapsedHeight)
                statusView.advancedExpanded = true
                checkExpanded.start()
            } catch (err) {
                root.fail(err.message)
            }
        }
    }

    Timer {
        id: checkExpanded
        interval: 150
        onTriggered: {
            try {
                require(statusView.implicitHeight > 600, "expanded CoreStatus height: " + statusView.implicitHeight)
                console.log("ROXI_PASS CoreStatus collapsed=" + root.collapsedHeight + " expanded=" + statusView.implicitHeight)
                Qt.quit()
            } catch (err) {
                root.fail(err.message)
            }
        }
    }

    Window {
        visible: true
        width: 480
        height: 700
        NativeViews.CoreStatus {
            id: statusView
            width: 460
            bridge: coreBridge
            showProfiles: true
        }
    }

    Component.onCompleted: Qt.callLater(() => coreBridge.refresh())
    Timer { interval: 15000; running: true; onTriggered: root.fail("deadline") }
}
