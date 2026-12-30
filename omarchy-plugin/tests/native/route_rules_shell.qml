import QtQuick
import QtQuick.Window
import Quickshell
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews

ShellRoot {
    id: root
    property int step: 0
    property string addedRuleId: ""

    function fail(msg) { console.error("ROXI_FAIL " + msg); Qt.exit(1) }
    function require(cond, msg) { if (!cond) throw new Error(msg) }

    NativeHandlers.RouteRulesBridge {
        id: bridge
        allowed: true
        onCompleted: {
            try {
                if (bridge.error) root.fail("step=" + root.step + " error=" + bridge.error)
                if (root.step === 0) {
                    require(bridge.snapshot && bridge.snapshot.settings.schema_initialized === true, "expected initialized v12")
                    root.step = 1
                    require(bridge.saveSettings("global", true, true, "provider_only", true), "saveSettings failed to start")
                } else if (root.step === 1) {
                    require(bridge.snapshot.settings.mode === "global", "mode mismatch")
                    require(bridge.snapshot.settings.dns_strategy === "provider_only", "dns mismatch")
                    root.step = 2
                    require(bridge.addRule("whole_device", "exclude", "suffix:ir", 10, true), "add exclude failed")
                } else if (root.step === 2) {
                    require(bridge.snapshot.rules.length === 1, "expected 1 rule")
                    root.step = 3
                    require(bridge.addRule("whole_device", "block", "exact:ads.example.com", 20, true), "add block failed")
                } else if (root.step === 3) {
                    require(bridge.snapshot.rules.length === 2, "expected 2 rules")
                    const irRule = bridge.snapshot.rules.find(r => r.matcher === "suffix:ir")
                    require(!!irRule, "missing suffix:ir rule")
                    root.addedRuleId = irRule.id
                    root.step = 4
                    require(bridge.evaluate("bank.ir", false, false, false), "evaluate ir failed")
                } else if (root.step === 4) {
                    require(bridge.decision && bridge.decision.target === "direct_bypass", "expected direct_bypass, got " + JSON.stringify(bridge.decision))
                    root.step = 5
                    require(bridge.evaluate("ads.example.com", false, false, false), "evaluate block failed")
                } else if (root.step === 5) {
                    require(bridge.decision && bridge.decision.target === "blocked_fail_closed", "expected blocked_fail_closed, got " + JSON.stringify(bridge.decision))
                    root.step = 6
                    require(bridge.removeRule(root.addedRuleId, true), "removeRule failed")
                } else if (root.step === 6) {
                    require(bridge.snapshot.rules.length === 1, "expected 1 rule after remove")
                    console.log("ROXI_PASS RouteRules lifecycle rules=2->1 sim=direct_bypass,blocked_fail_closed")
                    Qt.exit(0)
                }
            } catch (err) {
                root.fail("step=" + root.step + " " + err.message)
            }
        }
    }

    Window {
        visible: true
        width: 460
        height: 640
        NativeViews.RouteRules {
            id: view
            width: 440
            bridge: bridge
            expanded: false
        }
    }

    Component.onCompleted: Qt.callLater(() => {
        if (!bridge.load()) root.fail("initial load failed")
    })
    Timer { interval: 20000; running: true; onTriggered: root.fail("deadline step=" + root.step) }
}
