import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons

// Presentation only. Callers supply observed stages and sanitized diagnostics.
Rectangle {
    id: root
    required property string heading
    property string subtitle: ""
    property string summary: ""
    property string outcome: ""
    property bool operationActive: false
    property bool motionEnabled: true
    property var stages: []
    property var entries: []
    property real transferFraction: -1
    property string transferSummary: ""
    property string transferLabel: ""
    property real elapsedSeconds: -1
    readonly property bool determinate: isFinite(transferFraction) && transferFraction >= 0 && transferFraction <= 1
    readonly property bool succeeded: outcome === "ready" || outcome === "confirmed"
    property color foreground: Commons.Color.popups.text
    property color surface: Commons.Color.popups.background
    readonly property bool darkTheme: foreground.r + foreground.g + foreground.b > 1.5
    readonly property color accent: darkTheme ? "#8bd5b5" : "#16694b"
    readonly property color errorColor: darkTheme ? "#f4a6a6" : "#ad3030"
    readonly property color activeColor: darkTheme ? "#93c5fd" : "#235ba1"
    readonly property color warningColor: darkTheme ? "#f1cc86" : "#86551b"
    readonly property int completed: stages.filter(s => s.status === "done").length
    readonly property var activeStage: stages.find(s => s.status === "running")
    readonly property alias logViewer: logs
    implicitWidth: 320
    implicitHeight: body.implicitHeight + 24
    radius: 10
    color: Qt.rgba(foreground.r, foreground.g, foreground.b, 0.05)

    ColumnLayout {
        id: body
        anchors.fill: parent
        anchors.margins: 12
        spacing: 9
        RowLayout {
            Layout.fillWidth: true
            Rectangle {
                Layout.preferredWidth: 40
                Layout.preferredHeight: 40
                radius: 10
                color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.15)
                Text {font.family: Commons.Style.font.family; anchors.centerIn: parent; text: "R"; color: root.accent; font.bold: true; font.pixelSize: 22 }
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 3
                Text {font.family: Commons.Style.font.family; Layout.fillWidth: true; text: root.heading; color: root.foreground; font.bold: true; font.pixelSize: Commons.Style.font.title; textFormat: Text.PlainText; wrapMode: Text.Wrap }
                Text {font.family: Commons.Style.font.family; font.pixelSize: Commons.Style.font.body; Layout.fillWidth: true; text: root.subtitle; color: root.foreground; opacity: 0.78; textFormat: Text.PlainText; wrapMode: Text.Wrap }
            }
        }
        RowLayout {
            Layout.fillWidth: true
            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                text: root.succeeded ? qsTr("Verified at completion")
                    : root.operationActive ? (root.activeStage?.label ?? qsTr("Working…")) : qsTr("Review required")
                color: root.succeeded ? root.accent : root.operationActive ? root.activeColor : root.errorColor
                font.bold: true
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }
            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                text: qsTr("%1 / %2 stages").arg(root.completed).arg(root.stages.length)
                color: root.foreground
                opacity: 0.8
                textFormat: Text.PlainText
            }
        }
        Rectangle {
            id: track
            Layout.fillWidth: true
            Layout.preferredHeight: 11
            visible: root.operationActive || root.succeeded
            radius: 6
            clip: true
            color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.15)
            Rectangle {
                visible: root.determinate && root.operationActive
                height: parent.height
                width: parent.width * Math.max(0, Math.min(1, root.transferFraction))
                radius: 6
                color: root.accent
                Behavior on width { enabled: root.motionEnabled; NumberAnimation { duration: 160 } }
            }
            Rectangle {
                id: highlight
                visible: root.operationActive && !root.determinate && root.motionEnabled
                width: Math.min(track.width, Math.max(24, track.width * 0.28))
                height: track.height
                radius: 6
                color: root.accent
                NumberAnimation on x {
                    running: highlight.visible && root.visible
                    from: -highlight.width
                    to: track.width
                    duration: 1250
                    loops: Animation.Infinite
                }
            }
            Rectangle {
                visible: root.operationActive && !root.determinate && !root.motionEnabled
                anchors.centerIn: parent
                width: Math.min(track.width, Math.max(24, track.width * 0.28))
                height: track.height
                radius: 6
                color: root.accent
            }
            Rectangle {
                visible: !root.operationActive && root.succeeded
                anchors.fill: parent
                radius: 6
                color: root.accent
            }
        }
        RowLayout {
            Layout.fillWidth: true
            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                text: root.operationActive && root.determinate ? qsTr("%1% of measured transfer").arg(Math.floor(root.transferFraction * 100))
                    : root.elapsedSeconds >= 0 ? qsTr("Elapsed %1 s").arg(Math.floor(root.elapsedSeconds)) : ""
                color: root.foreground
                opacity: 0.75
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }
            ThemedCheckBox {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                visible: root.operationActive
                text: qsTr("Reduce motion")
                checked: !root.motionEnabled
                onToggled: root.motionEnabled = !checked
                palette.windowText: root.foreground
            }
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.transferLabel.length > 0
            text: root.transferLabel
            color: root.foreground
            font.bold: true
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.transferSummary.length > 0
            text: root.transferSummary
            color: root.foreground
            opacity: 0.9
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
        Repeater {
            model: root.stages
            delegate: InstallerStageRow {
                required property var modelData
                Layout.fillWidth: true
                label: modelData.label
                status: modelData.status
                foreground: root.foreground
                accent: root.accent
                activeColor: root.activeColor
                errorColor: root.errorColor
            }
        }
        InstallerLogViewer {
            id: logs
            Layout.fillWidth: true
            entries: root.entries
            foreground: root.foreground
            surface: root.surface
            accent: root.accent
            errorColor: root.errorColor
            infoColor: root.activeColor
            warningColor: root.warningColor
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            text: root.summary
            color: root.foreground
            opacity: 0.82
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
    }
}
