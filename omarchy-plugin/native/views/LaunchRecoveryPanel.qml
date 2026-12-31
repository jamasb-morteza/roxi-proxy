import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Native Omarchy overlay used by desktop launchers when a saved proxy fails.
// Submits one explicit choice via pure-Rust `roxiproxy resolve-recovery`.
Item {
  id: root

  property var shell: null
  property var manifest: null
  property bool opened: false
  property bool windowEnabled: true
  property bool busy: false
  property bool expired: false
  property bool resolved: false
  property string requestId: ""
  property string selectedProfileId: ""
  property string error: ""
  property var request: ({})

  readonly property string roxiproxyPath: Quickshell.env("ROXI_ROXIPROXY") || ((Quickshell.env("HOME") || "").replace(/\/$/, "") + "/.local/bin/roxiproxy")
  readonly property string appName: String(request.app_name || "Application")
  readonly property string connectionName: String(request.connection_name || "Selected connection")
  readonly property var profiles: Array.isArray(request.profiles) ? request.profiles : []
  readonly property var selectedProfile: profiles.find(item => item.id === selectedProfileId) || null

  function open(payloadJson) {
    var payload = {}
    try { payload = JSON.parse(String(payloadJson || "{}")) || {} } catch (e) {}
    if (!/^[0-9a-f]{32}$/.test(String(payload.request_id || ""))) return

    if (opened && requestId && !resolved)
      Quickshell.execDetached([roxiproxyPath, "resolve-recovery", requestId, "cancel"])

    request = payload
    requestId = String(payload.request_id)
    selectedProfileId = ""
    error = ""
    expired = false
    busy = false
    resolved = false
    var candidates = profiles.filter(item => item && item.id && item.id !== payload.failed_profile_id)
    var preferred = candidates.find(item => item.last_probe && item.last_probe.success === true)
      || candidates[0]
      || profiles.find(item => item && item.id)
    if (preferred) selectedProfileId = String(preferred.id)
    opened = true
    Qt.callLater(() => keyCatcher.forceActiveFocus())
  }

  function close() {
    if (opened && requestId && !resolved && !busy)
      Quickshell.execDetached([roxiproxyPath, "resolve-recovery", requestId, "cancel"])
    opened = false
    requestId = ""
    request = ({})
    selectedProfileId = ""
    busy = false
  }

  function dismiss() {
    if (shell && typeof shell.hide === "function")
      shell.hide((manifest && manifest.id) || "jamasb.app-proxy")
    else close()
  }

  function resolve(selection) {
    if (!opened || busy || !requestId) return
    if (expired) {
      resolved = true
      dismiss()
      return
    }
    if (selection !== "direct" && selection !== "cancel"
        && !profiles.some(item => item && item.id === selection)) return
    busy = true
    error = ""
    resolveProcess.command = [roxiproxyPath, "resolve-recovery", requestId, selection, "--json"]
    resolveProcess.running = true
  }

  Process {
    id: resolveProcess
    onExited: function(code, status) {
      root.busy = false
      if (code === 0) {
        root.resolved = true
        root.dismiss()
      } else {
        root.error = "Could not submit the recovery choice. The application was not launched."
      }
    }
  }

  Timer {
    interval: 1000
    repeat: true
    running: root.opened && !root.expired
    onTriggered: {
      if (Number(root.request.expires_at || 0) > 0
          && Date.now() / 1000 >= Number(root.request.expires_at)) {
        root.expired = true
        root.error = "This recovery request expired. Close this window and launch the application again."
        root.resolved = true
        Qt.callLater(() => root.dismiss())
      }
    }
  }

  PanelWindow {
    id: window
    visible: root.opened && root.windowEnabled
    anchors { top: true; bottom: true; left: true; right: true }
    color: "transparent"
    exclusionMode: ExclusionMode.Ignore
    WlrLayershell.namespace: "jamasb-roxiproxy-recovery"
    WlrLayershell.layer: WlrLayer.Overlay
    WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive

    Binding { target: window.contentItem; property: "LayoutMirroring.enabled"; value: Commons.I18n.rightToLeft }
    Binding { target: window.contentItem; property: "LayoutMirroring.childrenInherit"; value: true }

    Rectangle {
      anchors.fill: parent
      color: Qt.rgba(0, 0, 0, 0.78)
      MouseArea { anchors.fill: parent; onClicked: root.resolve("cancel") }
    }

    Item {
      id: keyCatcher
      anchors.fill: parent
      focus: true
      Keys.onEscapePressed: root.resolve("cancel")

      Rectangle {
        id: card
        anchors.centerIn: parent
        width: Math.min(Style.space(760), Math.max(Style.space(420), parent.width - Style.space(48)))
        height: Math.min(Style.space(690), parent.height - Style.space(48))
        radius: Style.space(14)
        color: Commons.Color.popups.background
        border.width: 1
        border.color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.10)

        MouseArea { anchors.fill: parent; onClicked: {} }

        ColumnLayout {
          anchors.fill: parent
          anchors.margins: Style.space(22)
          spacing: Style.space(12)

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(10)
            Text {
              text: "󰒍"
              color: Commons.Color.accent
              font.family: Style.font.family
              font.pixelSize: Style.space(30)
            }
            ColumnLayout {
              Layout.fillWidth: true
              spacing: Style.space(2)
              Text {
                Layout.fillWidth: true
                text: "Connection unavailable"
                color: Commons.Color.popups.text
                font.family: Style.font.family
                font.pixelSize: Style.font.title
                font.bold: true
                textFormat: Text.PlainText
              }
              Text {
                Layout.fillWidth: true
                text: root.appName + " · " + root.connectionName
                color: Commons.Color.popups.text
                opacity: 0.72
                font.family: Style.font.family
                font.pixelSize: Style.font.body
                elide: Text.ElideRight
                textFormat: Text.PlainText
              }
            }
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: failureText.implicitHeight + Style.space(24)
            radius: Style.space(10)
            color: Qt.rgba(Commons.Color.urgent.r, Commons.Color.urgent.g, Commons.Color.urgent.b, 0.11)
            Text {
              id: failureText
              anchors.fill: parent
              anchors.margins: Style.space(12)
              text: String(root.request.reason || "The selected connection failed its HTTPS connectivity check.")
              color: Commons.Color.popups.text
              font.family: Style.font.family
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
              textFormat: Text.PlainText
            }
          }

          Text {
            Layout.fillWidth: true
            text: "Choose another connection and test it before launching. Your saved application rule will not change."
            color: Commons.Color.popups.text
            opacity: 0.78
            font.family: Style.font.family
            font.pixelSize: Style.font.body
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
          }

          RowLayout {
            Layout.fillWidth: true
            Text {
              Layout.fillWidth: true
              text: "Available connections"
              color: Commons.Color.popups.text
              font.family: Style.font.family
              font.pixelSize: Style.font.subtitle
              font.bold: true
            }
            Text {
              text: root.profiles.length + " saved"
              color: Commons.Color.popups.text
              opacity: 0.6
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }
          }

          ListView {
            id: connectionList
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: Style.space(110)
            clip: true
            spacing: Style.space(6)
            model: root.profiles
            delegate: Rectangle {
              required property var modelData
              required property int index
              width: ListView.view.width
              height: Style.space(66)
              radius: Style.space(10)
              color: root.selectedProfileId === modelData.id
                ? Qt.rgba(Commons.Color.accent.r, Commons.Color.accent.g, Commons.Color.accent.b, 0.16)
                : Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.045)

              MouseArea {
                anchors.fill: parent
                enabled: !root.busy && !root.expired
                onClicked: root.selectedProfileId = String(modelData.id)
              }

              RowLayout {
                anchors.fill: parent
                anchors.margins: Style.space(10)
                spacing: Style.space(10)
                ColumnLayout {
                  Layout.fillWidth: true
                  spacing: Style.space(2)
                  Text {
                    Layout.fillWidth: true
                    text: String(modelData.name || "Unnamed connection")
                    color: Commons.Color.popups.text
                    font.family: Style.font.family
                    font.pixelSize: Style.font.body
                    font.bold: true
                    elide: Text.ElideRight
                    textFormat: Text.PlainText
                  }
                  Text {
                    Layout.fillWidth: true
                    text: String(modelData.group || "Ungrouped") + " · " + String(modelData.engine || "Unknown engine")
                    color: Commons.Color.popups.text
                    opacity: 0.62
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    elide: Text.ElideRight
                    textFormat: Text.PlainText
                  }
                }
                ColumnLayout {
                  Layout.alignment: Qt.AlignVCenter | Qt.AlignRight
                  spacing: Style.space(2)
                  readonly property var sample: modelData.last_probe || null
                  Text {
                    text: !parent.sample ? "Not checked"
                      : parent.sample.success ? "Available" : "Failed"
                    color: !parent.sample ? Commons.Color.popups.text
                      : parent.sample.success ? Commons.Color.accent : Commons.Color.urgent
                    opacity: !parent.sample ? 0.65 : 1
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: true
                    horizontalAlignment: Text.AlignRight
                  }
                  Text {
                    text: {
                      if (!parent.sample) return "No probe yet"
                      const latency = parent.sample.latency_ms !== null && parent.sample.latency_ms !== undefined
                        ? Number(parent.sample.latency_ms).toFixed(0) + " ms" : ""
                      const detail = parent.sample.success
                        ? (latency || "Connected")
                        : String(parent.sample.message || "Probe failed") + (latency ? " · " + latency : "")
                      const checkedAt = Number(parent.sample.checked_at || 0)
                      return detail + (checkedAt > 0
                        ? " · " + Qt.formatDateTime(new Date(checkedAt * 1000), "MM-dd hh:mm") : "")
                    }
                    color: Commons.Color.popups.text
                    opacity: 0.62
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    horizontalAlignment: Text.AlignRight
                    elide: Text.ElideLeft
                  }
                }
                Text {
                  visible: root.selectedProfileId === modelData.id
                  text: "󰄬"
                  color: Commons.Color.accent
                  font.family: Style.font.family
                  font.pixelSize: Style.space(20)
                }
              }
            }
            Text {
              anchors.centerIn: parent
              visible: root.profiles.length === 0
              text: "No saved connections are available."
              color: Commons.Color.popups.text
              opacity: 0.65
              font.family: Style.font.family
              font.pixelSize: Style.font.body
            }
          }

          Text {
            Layout.fillWidth: true
            visible: root.error !== ""
            text: root.error
            color: Commons.Color.urgent
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
          }

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(8)
            Button {
              Layout.fillWidth: true
              text: "Cancel launch"
              foreground: Commons.Color.popups.text
              bordered: false
              background: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.065)
              enabled: !root.busy
              onClicked: root.resolve("cancel")
            }
            Button {
              Layout.fillWidth: true
              text: "Use system routing"
              foreground: Commons.Color.popups.text
              bordered: false
              background: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.065)
              enabled: !root.busy && !root.expired
              onClicked: root.resolve("direct")
            }
            Button {
              Layout.fillWidth: true
              text: root.busy ? "Submitting…" : "Test and launch"
              foreground: Commons.Color.popups.text
              selected: true
              enabled: !root.busy && !root.expired && !!root.selectedProfileId
              onClicked: root.resolve(root.selectedProfileId)
            }
          }
          Text {
            Layout.fillWidth: true
            text: root.expired ? "Request expired" : "The selected connection is tested before launch. System routing keeps any active Whole Device tunnel in effect."
            color: Commons.Color.popups.text
            opacity: 0.55
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            horizontalAlignment: Text.AlignHCenter
          }
        }
      }
    }
  }
}
