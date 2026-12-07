import QtQuick
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property int remaining: 2
    NativeViews.CoreStatus {
        bridge: coreBridge
        width: 480
    }
    NativeHandlers.CoreBridge {
        id: coreBridge
        onCompleted: {
            const expected = Quickshell.env("ROXI_EXPECT_STATE")
            const detail = Quickshell.env("ROXI_EXPECT_DETAIL")
            const version = Quickshell.env("ROXI_EXPECT_VERSION")
            if (report.state !== expected || (detail && report.detail !== detail)
                || (version && report.core_version !== version)) {
                console.error("ROXI_FAIL " + JSON.stringify(report))
            } else {
                console.log("ROXI_PASS " + JSON.stringify(report))
            }
            root.remaining--
            if (root.remaining > 0) Qt.callLater(() => {
                if (!coreBridge.refresh()) {
                    console.error("ROXI_FAIL repeated refresh rejected")
                    Qt.quit()
                }
            })
            else Qt.quit()
        }
    }
    Component.onCompleted: {
        coreBridge.refresh()
        if (coreBridge.refresh()) console.error("ROXI_FAIL overlapping request accepted")
    }
    Timer {
        interval: 45000
        running: true
        onTriggered: { console.error("ROXI_FAIL test deadline"); Qt.quit() }
    }
}
