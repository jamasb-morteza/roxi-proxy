import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id: root
    required property var bridge

    function description(state) {
        switch (state) {
        case "unchecked": return qsTr("Core status has not been checked.")
        case "checking": return qsTr("Checking Core…")
        case "ready": return qsTr("Core is responding over local IPC.")
        case "missing": return bridge.report.can_install
            ? qsTr("Core is not installed. Installation controls are coming next.")
            : qsTr("Core is not installed. A trusted release is required.")
        case "installed_unverified": return qsTr("Core is installed but its service is not verified.")
        case "recovery_required": return qsTr("An interrupted operation requires recovery.")
        case "conflict": return qsTr("An existing installation needs review.")
        case "incompatible": return qsTr("Core uses an incompatible IPC version.")
        case "unresponsive": return qsTr("Core did not respond successfully.")
        case "runtime_unavailable": return qsTr("The user runtime directory is unavailable.")
        case "unsafe_runtime": return qsTr("The runtime directory or socket is unsafe.")
        default: return qsTr("Core status could not be verified.")
        }
    }

    Text {
        Layout.fillWidth: true
        text: qsTr("RoxiProxy Core (Rust)")
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        font.bold: true
    }
    Text {
        Layout.fillWidth: true
        text: root.description(root.bridge.report.state)
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    Text {
        Layout.fillWidth: true
        visible: root.bridge.report.state === "ready"
        text: qsTr("Version: %1").arg(root.bridge.report.core_version || "")
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
    }
    Text {
        Layout.fillWidth: true
        visible: !!root.bridge.report.detail && root.bridge.report.state !== "ready"
        text: root.bridge.report.detail || ""
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        opacity: 0.65
        wrapMode: Text.Wrap
    }
    Ui.Button {
        Layout.fillWidth: true
        text: qsTr("Refresh Core status")
        bordered: true
        focusable: true
        foreground: Commons.Color.popups.text
        enabled: !root.bridge.busy
        onClicked: root.bridge.refresh()
    }
    Text {
        Layout.fillWidth: true
        text: qsTr("Core health does not mean proxy or internet connectivity. Existing proxy controls still use the legacy backend.")
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        opacity: 0.65
        wrapMode: Text.Wrap
    }
}
