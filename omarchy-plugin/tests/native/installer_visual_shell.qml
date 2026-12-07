import QtQuick
import QtQuick.Window
import Quickshell
import "native/views" as NativeViews
import "native/dto/InstallerDiagnostics.js" as Diagnostics

ShellRoot {
    id: root
    property int testWidth: Number(Quickshell.env("ROXI_TEST_WIDTH"))
    property bool light: Quickshell.env("ROXI_TEST_LIGHT") === "1"
    property string output: Quickshell.env("ROXI_TEST_SCREENSHOT")
    property var sample: []
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    Window {
        id: window
        visible: true
        width: root.testWidth
        height: Math.ceil(card.implicitHeight + 24)
        color: root.light ? "#f5f7f5" : "#101315"
        Rectangle { anchors.fill: parent; color: window.color }
        NativeViews.InstallerProgressCard {
            id: card
            x: 12
            y: 12
            width: parent.width - 24
            height: implicitHeight
            foreground: root.light ? "#202825" : "#dce8e1"
            surface: window.color
            heading: "RoxiProxy Core · Installation"
            subtitle: "Release 0.1.0 · Bundled release"
            outcome: "running"
            operationActive: true
            motionEnabled: false
            elapsedSeconds: 2
            entries: root.sample
            stages: [
                {label:"Check existing Core",status:"done"},
                {label:"Read bundled release",status:"done"},
                {label:"Verify signature and checksums",status:"running"},
                {label:"Install verified files",status:"pending"},
                {label:"Start service and verify IPC",status:"pending"},
                {label:"Enable startup at login",status:"pending"},
                {label:"Refresh Core status",status:"pending"}
            ]
            summary: "You may close this panel. Do not exit or reload the shell during installation."
        }
    }
    Component.onCompleted: {
        let bounded = []
        for (let i=0;i<140;i++) bounded = Diagnostics.append(bounded,"info","discovering")
        if (bounded.length !== 128) return fail("diagnostics retention")
        bounded = Diagnostics.append(bounded,"info","TOKEN_SHOULD_NOT_APPEAR")
        if (bounded.length !== 128 || bounded.some(e => e.code === "TOKEN_SHOULD_NOT_APPEAR"))
            return fail("unknown event leaked")
        bounded = Diagnostics.append(bounded,"error","PRIVATE_TOKEN_SHOULD_NOT_APPEAR")
        if (bounded[127].code !== "UNRECOGNIZED_ERROR") return fail("unknown error leaked")
        for (const event of ["INSTALL_CONSENT_ACCEPTED","discovering","bundled_payload","verifying"])
            sample = Diagnostics.append(sample,"info",event)
        card.logViewer.expanded = true
        card.logViewer.following = false
        card.logViewer.severity = "info"
        if (card.logViewer.filtered.length !== 4) return fail("log count")
        card.logViewer.query = "checksums"
        if (card.logViewer.filtered.length !== 1) return fail("friendly description search")
        card.logViewer.query = ""
        card.logViewer.copyMode = true
        if (!card.logViewer.diagnosticText.includes("verifying")) return fail("copy text")
        card.logViewer.copyMode = false
        if (card.determinate || card.completed !== 2 || card.activeStage.status !== "running" || card.motionEnabled)
            return fail("unknown total or reduced motion")
        card.transferFraction = 0.25
        if (!card.determinate) return fail("known measured fraction")
        card.transferFraction = -1
        capture.start()
    }
    Timer {
        id: capture
        interval: 450
        onTriggered: {
            if (card.width <= 0 || card.height <= 0 || window.height < card.height)
                return root.fail("invalid geometry")
            if (!window.contentItem.grabToImage(result => {
                if (!result.saveToFile(root.output)) return root.fail("capture failed")
                console.log("ROXI_PASS visual card " + window.width + "x" + window.height + " " + (root.light ? "light" : "dark"))
                Qt.quit()
            })) root.fail("grab failed")
        }
    }
    Timer { interval: 10000; running: true; onTriggered: root.fail("visual deadline") }
}
