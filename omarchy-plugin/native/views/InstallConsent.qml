import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id: root
    required property var bridge
    property bool confirming: false
    readonly property var plan: bridge.report.installation ?? null
    readonly property bool eligible: !bridge.busy && bridge.report.state === "missing"
        && bridge.report.can_install && plan !== null
    visible: eligible
    onVisibleChanged: if (!visible) confirming = false

    Connections {
        target: root.bridge
        function onReportChanged() { root.confirming = false }
    }

    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        wrapMode: Text.Wrap
        text: root.plan ? qsTr("Release %1 · %2").arg(root.plan.version).arg(root.plan.target) : ""
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        wrapMode: Text.Wrap
        text: root.plan?.source === "bundled"
            ? qsTr("Verified bundled files · %1 MiB · Offline").arg((root.plan.payload_bytes / 1048576).toFixed(1))
            : qsTr("Download signed release over HTTPS if bundled files are absent. Download size is not yet known.")
    }
    Ui.Button {
        Layout.fillWidth: true
        visible: !root.confirming
        enabled: root.eligible
        text: root.bridge.installError ? qsTr("Retry installation") : qsTr("Install Core")
        foreground: Commons.Color.popups.text
        bordered: false
        background: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.07)
        focusable: true
        onClicked: root.confirming = true
    }
    Text {
        font.family: Commons.Style.font.family
        font.pixelSize: Commons.Style.font.body
        Layout.fillWidth: true
        visible: root.confirming
        text: qsTr("Install the signed Core in your user directory, start its service and enable startup at login? Existing settings are preserved. No root access is required.")
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        wrapMode: Text.Wrap
    }
    RowLayout {
        Layout.fillWidth: true
        visible: root.confirming
        Ui.Button {
            Layout.fillWidth: true
            text: qsTr("Cancel")
            bordered: false
            background: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.065)
            focusable: true
            foreground: Commons.Color.popups.text
            onClicked: root.confirming = false
        }
        Ui.Button {
            Layout.fillWidth: true
            text: root.plan?.source === "bundled" ? qsTr("Confirm offline installation") : qsTr("Confirm download and install")
            bordered: false
            background: Qt.rgba(Commons.Color.accent.r, Commons.Color.accent.g, Commons.Color.accent.b, 0.16)
            focusable: true
            foreground: Commons.Color.popups.text
            enabled: root.eligible && root.confirming
            onClicked: {
                if (root.eligible && root.confirming) root.bridge.install(true)
                root.confirming = false
            }
        }
    }
}
