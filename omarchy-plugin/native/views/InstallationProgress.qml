import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons

ColumnLayout {
    id: root
    required property var bridge
    visible: bridge.installationOutcome !== ""
    spacing: 5

    readonly property var labels: [
        qsTr("Check existing Core"),
        bridge.progress.stages[1] === "downloading" ||
            (bridge.progress.stages.length < 2 && bridge.attemptedSource === "online")
            ? qsTr("Acquire signed release") : qsTr("Read bundled release"),
        qsTr("Verify signature and checksums"),
        qsTr("Install verified files"),
        qsTr("Start service and verify IPC"),
        qsTr("Enable startup at login"),
        qsTr("Refresh Core status")
    ]
    readonly property int index: bridge.progress.index
    readonly property bool inFlight: bridge.installationOutcome === "running"
        || bridge.installationOutcome === "verifying_status"
    // A stage event announces entry, not completion. "installed" marks file completion.
    readonly property int currentRow: index < 0 ? 0 : index < 4 ? index
        : index < 7 ? index - 1 : 6
    function completedRow(row) {
        if (row === 0) return index >= 1
        if (row === 1) return index >= 2
        if (row === 2) return index >= 3
        if (row === 3) return index >= 4
        if (row === 4) return index >= 6
        if (row === 5) return index >= 7
        return bridge.installationOutcome === "ready"
    }

    Text {
        Layout.fillWidth: true
        text: qsTr("Installation · %1").arg(root.bridge.attemptedVersion)
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        font.bold: true
    }
    Controls.ProgressBar {
        Layout.fillWidth: true
        visible: root.inFlight
        indeterminate: true
    }
    Repeater {
        model: root.labels
        delegate: RowLayout {
            required property int index
            required property string modelData
            Layout.fillWidth: true
            Text {
                text: root.completedRow(index) ? "✓" :
                    root.currentRow === index && root.inFlight ? "…" : "○"
                color: Commons.Color.popups.text
                opacity: root.completedRow(index) || root.currentRow === index ? 1 : 0.45
                textFormat: Text.PlainText
            }
            Text {
                Layout.fillWidth: true
                text: modelData
                textFormat: Text.PlainText
                color: Commons.Color.popups.text
                opacity: root.completedRow(index) || root.currentRow === index ? 1 : 0.55
                wrapMode: Text.Wrap
            }
        }
    }
    Text {
        Layout.fillWidth: true
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        wrapMode: Text.Wrap
        text: root.inFlight ? qsTr("You may close this panel. Installation continues; do not reload or exit the shell during installation.")
            : root.bridge.installationOutcome === "ready" ? qsTr("Installation finished with verified readiness. Some steps may have been skipped if an existing Core was reused.")
            : qsTr("Installation did not finish with verified readiness. Review the refreshed Core status.")
    }
}
