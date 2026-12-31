import QtQuick
import Quickshell
import QtQuick.Controls as Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui as Ui

Controls.ScrollView {
  id: tree
  property var items: []
  property var lastProbes: ({})
  property var lastAppProbes: ({})
  property string checkingId: ""
  property string checkingAppId: ""
  property var groups: ({})
  property string collection: ""
  property string search: ""
  property string selectedItem: ""
  property string selectedGroup: "__none"
  property var collapsed: ({})
  signal itemSelected(string itemId)
  signal deleteRequested(string kind, string itemId, Item anchor)
  signal renameRequested(string kind, string itemId, string name)
  property string editingKind: ""
  property string editingId: ""
  function isolateBidi(value) { return "\u2068" + String(value || "") + "\u2069" }
  function isEditing(kind, id) { return editingKind === kind && editingId === id }
  function beginEdit(kind, id) { editingKind = kind; editingId = id }
  function cancelEdit() { editingKind = ""; editingId = "" }
  function saveEdit(kind, id, name) {
    const value = name.trim()
    if (!value || value.length > (kind === "group" ? 60 : 100) || !deletionEnabled) return
    cancelEdit()
    renameRequested(kind, id, value)
  }
  onSearchChanged: cancelEdit()
  onVisibleChanged: if (!visible) cancelEdit()
  property bool deletionEnabled: true

  component InlineIcon: Item {
    id: trash
    property string tooltip: "Delete"
    property string glyph: "󰆴"
    property color ink: Commons.Color.popups.text
    property color hoverInk: ink
    signal clicked()
    width: Style.space(23)
    height: Style.space(32)
    activeFocusOnTab: enabled
    Accessible.role: Accessible.Button
    Accessible.name: tooltip
    Accessible.onPressAction: if (enabled) clicked()
    Keys.onReturnPressed: if (enabled) clicked()
    Keys.onEnterPressed: if (enabled) clicked()
    Keys.onSpacePressed: if (enabled) clicked()
    Text {
      anchors.centerIn: parent
      text: trash.glyph
      textFormat: Text.PlainText
      color: pointer.containsMouse || trash.activeFocus ? trash.hoverInk : trash.ink
      opacity: !trash.enabled ? 0.35 : (pointer.containsMouse || trash.activeFocus ? 1 : 0.6)
      font.family: Style.font.family
      font.pixelSize: Style.font.icon
    }
    MouseArea {
      id: pointer
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: trash.clicked()
    }
    Controls.ToolTip.visible: pointer.containsMouse && trash.enabled
    Controls.ToolTip.text: trash.tooltip
    Controls.ToolTip.delay: 450
  }
  component RenameField: Controls.TextField {
    property string originalName: ""
    property string kind: ""
    property string targetId: ""
    maximumLength: kind === "group" ? 60 : 100
    color: Commons.Color.popups.text
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    selectByMouse: true
    leftPadding: Style.space(5)
    rightPadding: Style.space(5)
    background: Rectangle {
      color: Commons.Color.popups.background
      radius: Style.cornerRadius
      border.color: Commons.Color.accent
    }
    onVisibleChanged: if (visible) { text = originalName; forceActiveFocus(); selectAll() }
    onAccepted: tree.saveEdit(kind, targetId, text)
    Keys.onEscapePressed: function(event) { tree.cancelEdit(); event.accepted = true }
  }
  component RowActions: Row {
    id: actions
    property string kind: ""
    property string targetId: ""
    property string targetName: ""
    property string draft: ""
    property bool allowRename: true
    // Row actions stay out of the way until the row is hovered, selected, edited or reached by keyboard.
    property bool revealed: false
    readonly property bool editing: tree.isEditing(kind, targetId)
    readonly property bool shown: revealed || editing || renameIcon.activeFocus || deleteIcon.activeFocus
    spacing: Style.space(2)
    opacity: shown ? 1 : 0
    Behavior on opacity { NumberAnimation { duration: 120 } }
    InlineIcon {
      id: renameIcon
      visible: actions.allowRename
      glyph: actions.editing ? "󰄬" : "󰏫"
      ink: actions.editing ? Commons.Color.accent : Commons.Color.popups.text
      hoverInk: Commons.Color.accent
      tooltip: actions.editing ? "Save name" : "Rename"
      enabled: tree.deletionEnabled && (!actions.editing || actions.draft.trim().length > 0)
      onClicked: {
        if (actions.editing) tree.saveEdit(actions.kind, actions.targetId, actions.draft)
        else tree.beginEdit(actions.kind, actions.targetId)
      }
    }
    InlineIcon {
      id: deleteIcon
      glyph: actions.editing ? "󰅖" : "󰆴"
      ink: Commons.Color.popups.text
      hoverInk: actions.editing ? Commons.Color.popups.text : "#ff7777"
      tooltip: actions.editing ? "Cancel" : (actions.kind === "group" ? "Delete group" : tree.collection === "apps" ? "Remove application" : "Delete proxy")
      enabled: tree.deletionEnabled
      onClicked: {
        if (actions.editing) tree.cancelEdit()
        else tree.deleteRequested(actions.kind, actions.targetId, deleteIcon)
      }
    }
  }
  signal groupSelected(string groupId)
  signal moveRequested(string itemId, string groupId)
  clip: true
  contentWidth: availableWidth

  function members(groupId) {
    return items.filter(item => (item.group || "") === groupId &&
                        item.label.toLowerCase().includes(search.toLowerCase()))
  }

  Column {
    width: tree.availableWidth
    spacing: Style.space(8)
    Repeater {
      model: Object.keys(tree.groups).map(id => ({id: id, label: tree.groups[id]})).concat([{id: "", label: "Ungrouped"}])
      Item {
        id: section
        required property var modelData
        width: parent.width
        implicitHeight: contents.implicitHeight
        Column {
          id: contents
          width: parent.width
          spacing: Style.space(4)
          Item {
            id: groupRow
            width: parent.width
            height: groupButton.implicitHeight
            readonly property bool isVirtualGroup: section.modelData.id === "__rust_core"
            readonly property bool editing: !isVirtualGroup && tree.isEditing("group", section.modelData.id)
            HoverHandler { id: groupHover }
            Ui.Button {
              id: groupButton
              implicitHeight: Style.space(34)
              anchors.fill: parent
              text: ""
              leftAlign: true
              bordered: false
              radius: Style.space(8)
              selected: tree.selectedGroup === section.modelData.id || drop.containsDrag
              foreground: Commons.Color.popups.text
              focusable: true
              onClicked: {
                if (groupRow.editing) return
                tree.cancelEdit()
                const next = Object.assign({}, tree.collapsed)
                next[section.modelData.id] = !next[section.modelData.id]
                tree.collapsed = next
                tree.groupSelected(section.modelData.id)
              }
              Text {
                anchors.left: parent.left
                anchors.leftMargin: Style.space(8)
                anchors.right: parent.right
                anchors.rightMargin: (section.modelData.id && !groupRow.isVirtualGroup) ? groupActions.width + Style.space(10) : Style.space(8)
                anchors.verticalCenter: parent.verticalCenter
                visible: !groupRow.editing
                text: (tree.collapsed[section.modelData.id] ? "▸ " : "▾ ") + tree.isolateBidi(section.modelData.label) + " (" + tree.members(section.modelData.id).length + ")"
                horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                textFormat: Text.PlainText
                color: Commons.Color.popups.text
                font.family: Style.font.family
                font.pixelSize: Style.font.body
                font.bold: true
                elide: Text.ElideRight
              }
            }
            RenameField {
              id: groupEditor
              anchors.left: parent.left
              anchors.leftMargin: Style.space(5)
              anchors.right: groupActions.left
              anchors.rightMargin: Style.space(4)
              anchors.verticalCenter: parent.verticalCenter
              height: Style.space(30)
              z: 2
              visible: !!section.modelData.id && !groupRow.isVirtualGroup && groupRow.editing
              originalName: section.modelData.label
              kind: "group"
              targetId: section.modelData.id
            }
            RowActions {
              id: groupActions
              anchors.right: parent.right
              anchors.rightMargin: Style.space(4)
              anchors.verticalCenter: parent.verticalCenter
              z: 3
              visible: !!section.modelData.id && !groupRow.isVirtualGroup
              revealed: groupHover.hovered || groupButton.activeFocus || tree.selectedGroup === section.modelData.id
              kind: "group"
              targetId: section.modelData.id
              targetName: section.modelData.label
              draft: groupEditor.text
            }
          }
          Column {
            width: parent.width
            spacing: Style.space(4)
            visible: !tree.collapsed[section.modelData.id]
            Repeater {
              model: tree.members(section.modelData.id)
              Item {
                id: itemRow
                required property var modelData
                width: parent.width - Style.space(24)
                x: Style.space(24)
                height: row.implicitHeight
                readonly property bool editing: tree.isEditing("item", modelData.id)
                HoverHandler { id: itemHover }
                Ui.Button {
                  id: row
                  readonly property var modelData: itemRow.modelData
                  readonly property string itemId: modelData.id
                  readonly property string collection: tree.collection
                  anchors.fill: parent
                  text: ""
                  implicitHeight: Style.space(tree.collection === "profiles" ? 52 : tree.collection === "apps" ? 48 : 38)
                  selected: tree.selectedItem === modelData.id
                  leftAlign: true
                  bordered: false
                  radius: Style.space(8)
                  foreground: Commons.Color.popups.text
                  focusable: true
                  verticalPadding: Style.space(9)
                  Row {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.margins: Style.space(8)
                    anchors.rightMargin: itemActions.width + Style.space(10)
                    visible: !itemRow.editing
                    spacing: Style.space(8)
                    Image {
                      id: appIcon
                      visible: tree.collection === "apps"
                      width: visible ? Style.space(22) : 0
                      height: width
                      anchors.verticalCenter: parent.verticalCenter
                      fillMode: Image.PreserveAspectFit
                      source: {
                        const icon = row.modelData.icon || "application-x-executable"
                        return icon.startsWith("/") ? "file://" + icon :
                          (Quickshell.iconPath(icon, true) || Quickshell.iconPath("application-x-executable", true))
                      }
                    }
                    Column {
                      width: parent.width - (appIcon.visible ? appIcon.width + parent.spacing : 0)
                      anchors.verticalCenter: parent.verticalCenter
                      spacing: Style.space(3)
                      Text {
                        width: parent.width
                        textFormat: Text.PlainText
                        text: tree.isolateBidi(row.modelData.label)
                        horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                        color: Commons.Color.popups.text
                        font.family: Style.font.family
                        font.pixelSize: Style.font.body
                        elide: Text.ElideRight
                      }
                      Text {
                        width: parent.width
                        visible: tree.collection === "profiles" || tree.collection === "apps"
                        readonly property bool isCoreOnly: row.modelData.coreOnly === true
                        readonly property var sample: tree.collection === "profiles"
                            ? tree.lastProbes[row.itemId] : tree.lastAppProbes[row.itemId]
                        readonly property bool checking: tree.collection === "profiles"
                          ? tree.checkingId === row.itemId : tree.checkingAppId === row.itemId
                        text: checking ? "Checking…" : sample ?
                            (sample.supported === false ? "Native probe unavailable" :
                             sample.success ? (tree.collection === "profiles" ? "OK · " + sample.latency_ms + " ms" :
                               "Reachable · " + sample.transport) : "Failed") +
                            " · " + Qt.formatDateTime(new Date(sample.checked_at * 1000), "MM-dd HH:mm")
                          : isCoreOnly
                            ? (String(row.modelData.protocol || "").toUpperCase() || "Not checked")
                            : "Not checked"
                        textFormat: Text.PlainText
                        horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                        color: sample ? (sample.supported === false ? Commons.Color.popups.text :
                            sample.success ? "#8acb88" : "#ff7777")
                          : Commons.Color.popups.text
                        opacity: sample ? 0.95 : 0.55
                        font.family: Style.font.family
                        font.pixelSize: Style.font.caption
                        elide: Text.ElideRight
                      }
                    }
                  }
                  onClicked: { if (!itemRow.editing) { tree.cancelEdit(); tree.itemSelected(modelData.id) } }
                  DragHandler {
                    id: handler
                    enabled: !itemRow.editing
                    target: ghost
                    onActiveChanged: {
                      if (active) {
                        ghost.Drag.active = true
                      } else {
                        ghost.Drag.drop()
                        ghost.Drag.active = false
                        ghost.x = 0
                        ghost.y = 0
                      }
                    }
                  }
                  Rectangle {
                    id: ghost
                    width: row.width
                    height: row.height
                    visible: handler.active
                    z: 100
                    color: Commons.Color.popups.background
                    radius: Style.cornerRadius
                    opacity: 0.9
                    Drag.source: row
                    Drag.keys: [tree.collection]
                    Drag.supportedActions: Qt.MoveAction
                    Drag.hotSpot.x: width / 2
                    Drag.hotSpot.y: height / 2
                    Text {
                      anchors.fill: parent
                      anchors.margins: Style.space(8)
                      textFormat: Text.PlainText
                      text: tree.isolateBidi(row.modelData.label)
                      horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                      color: Commons.Color.popups.text
                      font.family: Style.font.family
                      font.pixelSize: Style.font.body
                      elide: Text.ElideRight
                    }
                  }
                }
                RenameField {
                  id: itemEditor
                  anchors.left: parent.left
                  anchors.leftMargin: Style.space(5)
                  anchors.right: itemActions.left
                  anchors.rightMargin: Style.space(4)
                  anchors.verticalCenter: parent.verticalCenter
                  height: Style.space(30)
                  z: 2
                  visible: itemRow.editing
                  originalName: itemRow.modelData.label
                  kind: "item"
                  targetId: itemRow.modelData.id
                }
                RowActions {
                  id: itemActions
                  anchors.right: parent.right
                  anchors.rightMargin: Style.space(4)
                  anchors.verticalCenter: parent.verticalCenter
                  z: 3
                  kind: "item"
                  revealed: itemHover.hovered || row.activeFocus || tree.selectedItem === itemRow.modelData.id
                  allowRename: itemRow.modelData.coreOnly !== true
                  targetId: itemRow.modelData.id
                  targetName: itemRow.modelData.label
                  draft: itemEditor.text
                }
              }
            }
          }
        }
        DropArea {
          id: drop
          anchors.fill: parent
          keys: [tree.collection]
          onDropped: function(event) {
            if (event.source && event.source.collection === tree.collection) {
              tree.moveRequested(event.source.itemId, section.modelData.id)
              event.acceptProposedAction()
            }
          }
        }
      }
    }
  }
}
