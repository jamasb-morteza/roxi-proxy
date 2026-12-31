import QtQuick
import QtQuick.Layouts
import Quickshell
import qs.Commons as Commons

Scope {
  id: testScope
  property bool rtl: Quickshell.env("ROXI_TEST_RTL") === "1"

  FloatingWindow {
    id: win
    width: 480
    height: 460
    visible: true

    Rectangle {
      anchors.fill: parent
      color: "#1e1e2e"
      LayoutMirroring.enabled: testScope.rtl
      LayoutMirroring.childrenInherit: true

      GroupedConnectionPicker {
        id: picker
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.margins: 20
        groups: ({
          "def": "Default",
          "yara": "Yara VPN",
          "empty": "Empty Group"
        })
        model: [
          { id: "p1", label: "Finland", group: "def" },
          { id: "p2", label: "Amsterdam", group: "def" },
          { id: "p3", label: "🇩🇪 Germany1", group: "yara" },
          { id: "p4", label: "تست فارسی", group: "yara" }
        ]
        probes: ({
          "p1": { success: true, latency_ms: 450 },
          "p2": { success: false, latency_ms: 0 }
        })
        value: "p1"
      }
    }

    Timer {
      interval: 120
      running: true
      repeat: false
      onTriggered: {
        let failures = []
        if (picker.currentText !== "Finland") failures.push("bad initial currentText: " + picker.currentText)
        if (picker.currentGroupLabel !== "Default") failures.push("bad initial groupLabel: " + picker.currentGroupLabel)
        // Expected 2 headers + 4 items = 6 rows (empty group omitted).
        if (picker.rows.length !== 6) failures.push("expected 6 rows, got " + picker.rows.length)
        if (picker.rows[0].kind !== "header" || picker.rows[0].label !== "Default" || picker.rows[0].count !== 2) {
          failures.push("bad first header row")
        }
        // Collapse Default -> 2 headers + 2 Yara items = 4 rows.
        picker.toggleGroup("def")
        if (picker.rows.length !== 4) failures.push("expected 4 rows after collapse, got " + picker.rows.length)
        // Expand back & select p4.
        picker.toggleGroup("def")
        picker.selectItem("p4")
        if (picker.currentValue !== "p4" || picker.currentGroupLabel !== "Yara VPN") {
          failures.push("selection failed: " + picker.currentValue + "/" + picker.currentGroupLabel)
        }
        // Test BiDi isolation and keyboard moveHighlight skips headers.
        const iso = picker.isolateBidi("تست فارسی")
        if (iso.charCodeAt(0) !== 0x2068 || iso.charCodeAt(iso.length - 1) !== 0x2069) {
          failures.push("missing BiDi isolation")
        }
        picker.open()
        picker.highlightedIndex = 0
        picker.moveHighlight(1)
        if (picker.rows[picker.highlightedIndex].kind !== "item") {
          failures.push("moveHighlight landed on header")
        }
        picker.close()
        if (failures.length) {
          console.error("ROXI_FAIL grouped_picker: " + failures.join("; "))
          Qt.exit(1)
        }
        console.log("ROXI_PASS grouped_picker rtl=" + testScope.rtl + " rows=" + picker.rows.length + " selected=" + picker.currentValue + " group=" + picker.currentGroupLabel)
        Qt.exit(0)
      }
    }
  }
}
