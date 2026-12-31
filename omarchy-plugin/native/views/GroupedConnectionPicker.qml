import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import qs.Ui as Ui

// Grouped searchable single-select dropdown for proxy connections.
// Displays non-selectable collapsible group headers with member counts,
// indented BiDi-safe profile rows with optional probe status dots, and
// live filtering across both profile labels and group names.
Item {
  id: root

  property var model: []
  property var groups: ({})
  property var probes: ({})
  property string value: ""
  property alias currentValue: root.value
  property string triggerLabel: ""
  property string placeholderText: "Search connections or groups…"
  property string emptyText: "No matches"
  property var collapsedGroups: ({})
  property int highlightedIndex: -1

  readonly property int currentIndex: model.findIndex(item => item.id === value)
  readonly property string currentText: currentIndex >= 0 ? String(model[currentIndex].label || "") : ""
  readonly property string currentGroupLabel: currentIndex >= 0 ? groupLabelFor(model[currentIndex].group) : ""
  readonly property bool popupOpen: popup.opened

  signal changed(string value)

  implicitWidth: Style.spacing.searchableDropdownWidth
  implicitHeight: Style.spacing.controlHeight
  Layout.fillWidth: true

  function isolateBidi(text) {
    return "\u2068" + String(text || "") + "\u2069"
  }

  function indexOfValue(key) {
    return model.findIndex(item => item.id === key)
  }

  function open() { popup.open() }
  function close() { popup.close() }
  function toggle() { popup.opened ? popup.close() : popup.open() }

  function groupLabelFor(groupId) {
    const key = String(groupId || "")
    if (key && groups && groups[key]) return String(groups[key])
    if (key === "__rust_core") return "Saved in Core"
    if (key) return key
    return "Other"
  }

  function orderedGroupIds() {
    const seen = {}
    const out = []
    if (groups) {
      const keys = Object.keys(groups)
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i]
        if (!seen[k]) {
          seen[k] = true
          out.push(k)
        }
      }
    }
    for (let i = 0; i < model.length; i++) {
      const g = String(model[i].group || "")
      if (!seen[g]) {
        seen[g] = true
        out.push(g)
      }
    }
    return out
  }

  function toggleGroup(groupId) {
    const next = Object.assign({}, collapsedGroups)
    next[groupId] = !next[groupId]
    collapsedGroups = next
  }

  function buildRows(items, grpMap, collapsed, queryText, probeMap) {
    const q = String(queryText || "").trim().toLowerCase()
    const buckets = {}
    for (let i = 0; i < items.length; i++) {
      const item = items[i]
      if (!item || !item.id) continue
      const g = String(item.group || "")
      const gLabel = groupLabelFor(g)
      const pLabel = String(item.label || "")
      if (q && pLabel.toLowerCase().indexOf(q) === -1 && gLabel.toLowerCase().indexOf(q) === -1) {
        continue
      }
      if (!buckets[g]) buckets[g] = []
      buckets[g].push(item)
    }

    const ids = orderedGroupIds()
    const rows = []
    for (let i = 0; i < ids.length; i++) {
      const gid = ids[i]
      const members = buckets[gid]
      if (!members || !members.length) continue
      const isCollapsed = !q && !!collapsed[gid]
      const gLabel = groupLabelFor(gid)
      rows.push({
        kind: "header",
        groupId: gid,
        label: gLabel,
        count: members.length,
        collapsed: isCollapsed,
        itemId: ""
      })
      if (!isCollapsed) {
        for (let j = 0; j < members.length; j++) {
          const m = members[j]
          rows.push({
            kind: "item",
            groupId: gid,
            groupLabel: gLabel,
            itemId: String(m.id),
            label: String(m.label || ""),
            probe: probeMap && probeMap[m.id] ? probeMap[m.id] : null,
            collapsed: false,
            count: 0
          })
        }
      }
    }
    return rows
  }

  readonly property var rows: buildRows(model, groups, collapsedGroups, searchField.text, probes)

  function selectItem(itemId) {
    if (!itemId) return
    root.value = itemId
    root.changed(itemId)
    popup.close()
  }

  function moveHighlight(step) {
    if (!rows.length) {
      highlightedIndex = -1
      return
    }
    let idx = highlightedIndex
    for (let attempts = 0; attempts < rows.length; attempts++) {
      idx = (idx + step + rows.length) % rows.length
      if (rows[idx].kind === "item") {
        highlightedIndex = idx
        resultList.positionViewAtIndex(idx, ListView.Contain)
        return
      }
    }
  }

  onModelChanged: {
    if (currentIndex < 0) value = model.length ? model[0].id : ""
  }

  onRowsChanged: {
    if (highlightedIndex >= rows.length || (highlightedIndex >= 0 && rows[highlightedIndex].kind !== "item")) {
      highlightedIndex = rows.findIndex(r => r.kind === "item" && r.itemId === root.value)
      if (highlightedIndex < 0) highlightedIndex = rows.findIndex(r => r.kind === "item")
    }
  }

  Rectangle {
    id: trigger
    anchors.fill: parent
    radius: Style.space(8)
    activeFocusOnTab: true
    enabled: root.enabled

    readonly property bool _focused: trigger.activeFocus || popup.opened
    readonly property bool _hot: triggerHover.hovered
    color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, trigger._focused ? 0.11 : (trigger._hot ? 0.085 : 0.06))
    border.width: trigger.activeFocus ? 1.5 : 0
    border.color: Commons.Color.accent
    Behavior on color { ColorAnimation { duration: 110 } }

    HoverHandler { id: triggerHover }

    MouseArea {
      anchors.fill: parent
      cursorShape: root.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
      onClicked: {
        trigger.forceActiveFocus()
        root.toggle()
      }
    }

    Keys.onPressed: function(event) {
      if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter || event.key === Qt.Key_Space || event.key === Qt.Key_Down) {
        root.toggle()
        event.accepted = true
      } else if (event.key === Qt.Key_Escape && popup.opened) {
        popup.close()
        event.accepted = true
      }
    }

    RowLayout {
      anchors.fill: parent
      anchors.leftMargin: Style.spacing.controlPaddingX
      anchors.rightMargin: Style.spacing.controlGap
      spacing: Style.space(6)

      Text {
        Layout.fillWidth: true
        textFormat: Text.PlainText
        text: root.currentIndex >= 0 ? root.isolateBidi(root.currentText) : (root.triggerLabel || "Select…")
        color: Commons.Color.popups.text
        opacity: root.enabled ? (root.currentIndex >= 0 ? 1.0 : 0.7) : 0.45
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        elide: Text.ElideRight
        horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
      }

      Text {
        visible: root.currentIndex >= 0 && !!root.currentGroupLabel
        textFormat: Text.PlainText
        text: root.isolateBidi(root.currentGroupLabel)
        color: Commons.Color.popups.text
        opacity: root.enabled ? 0.58 : 0.35
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
        elide: Text.ElideRight
        Layout.maximumWidth: Style.space(120)
      }

      Text {
        text: popup.opened ? "󰅃" : "󰅀"
        color: Commons.Color.popups.text
        opacity: root.enabled ? 0.75 : 0.4
        font.family: Style.font.family
        font.pixelSize: Style.font.body
      }
    }
  }

  Controls.Popup {
    id: popup
    x: root.LayoutMirroring.enabled ? Math.min(0, trigger.width - width) : 0
    y: trigger.height + 4
    width: Math.max(trigger.width, Style.space(320))
    height: Math.min(Style.space(340), popupColumn.implicitHeight + 16)
    padding: 8
    closePolicy: Controls.Popup.CloseOnEscape | Controls.Popup.CloseOnPressOutside

    onOpened: {
      searchField.text = ""
      const selectedIdx = root.rows.findIndex(r => r.kind === "item" && r.itemId === root.value)
      root.highlightedIndex = selectedIdx >= 0 ? selectedIdx : root.rows.findIndex(r => r.kind === "item")
      if (root.highlightedIndex >= 0) resultList.positionViewAtIndex(root.highlightedIndex, ListView.Center)
      searchField.forceActiveFocus()
    }
    onClosed: {
      searchField.text = ""
    }

    background: Rectangle {
      color: Commons.Color.popups.background
      border.width: 1
      border.color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.10)
      radius: Style.space(12)
    }

    contentItem: ColumnLayout {
      id: popupColumn
      spacing: 8

      Controls.TextField {
        id: searchField
        Layout.fillWidth: true
        placeholderText: root.placeholderText
        color: Commons.Color.popups.text
        placeholderTextColor: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.5)
        selectionColor: Commons.Color.accent
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
        leftPadding: Style.spacing.controlPaddingX
        rightPadding: Style.spacing.controlPaddingX
        topPadding: 7
        bottomPadding: 7
        background: Rectangle {
          color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, parent.activeFocus ? 0.09 : 0.055)
          border.width: parent.activeFocus ? 1.5 : 0
          border.color: Commons.Color.accent
          radius: Style.space(8)
        }
        Keys.onDownPressed: function(event) { root.moveHighlight(1); event.accepted = true }
        Keys.onUpPressed: function(event) { root.moveHighlight(-1); event.accepted = true }
        Keys.onReturnPressed: function(event) {
          if (root.highlightedIndex >= 0 && root.highlightedIndex < root.rows.length && root.rows[root.highlightedIndex].kind === "item") {
            root.selectItem(root.rows[root.highlightedIndex].itemId)
          }
          event.accepted = true
        }
        Keys.onEnterPressed: function(event) {
          if (root.highlightedIndex >= 0 && root.highlightedIndex < root.rows.length && root.rows[root.highlightedIndex].kind === "item") {
            root.selectItem(root.rows[root.highlightedIndex].itemId)
          }
          event.accepted = true
        }
        Keys.onEscapePressed: function(event) { popup.close(); event.accepted = true }
      }

      ListView {
        id: resultList
        Layout.fillWidth: true
        Layout.preferredHeight: Math.min(Style.space(276), Math.max(Style.space(36), contentHeight))
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        model: root.rows
        Controls.ScrollBar.vertical: Controls.ScrollBar { policy: Controls.ScrollBar.AsNeeded }

        delegate: Item {
          id: rowItem
          width: resultList.width
          height: modelData.kind === "header" ? Style.space(28) : Style.space(32)

          Rectangle {
            anchors.fill: parent
            anchors.topMargin: modelData.kind === "header" && index > 0 ? 4 : 0
            radius: 6
            color: {
              if (modelData.kind === "header") {
                return Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, rowHover.hovered ? 0.08 : 0.045)
              }
              if (index === root.highlightedIndex || rowHover.hovered) {
                return Qt.rgba(Commons.Color.accent.r, Commons.Color.accent.g, Commons.Color.accent.b, 0.16)
              }
              if (modelData.itemId === root.value) {
                return Qt.rgba(Commons.Color.accent.r, Commons.Color.accent.g, Commons.Color.accent.b, 0.10)
              }
              return "transparent"
            }

            HoverHandler { id: rowHover }

            MouseArea {
              anchors.fill: parent
              cursorShape: Qt.PointingHandCursor
              onClicked: {
                if (modelData.kind === "header") {
                  root.toggleGroup(modelData.groupId)
                } else {
                  root.selectItem(modelData.itemId)
                }
              }
            }

            RowLayout {
              anchors.fill: parent
              anchors.leftMargin: modelData.kind === "header" ? 8 : 22
              anchors.rightMargin: 8
              spacing: 6

              Text {
                font.family: Commons.Style.font.family
                visible: modelData.kind === "header"
                text: modelData.collapsed ? "▸" : "▾"
                color: Commons.Color.popups.text
                opacity: 0.65
                font.pixelSize: Style.font.caption
              }

              Rectangle {
                visible: modelData.kind === "item"
                width: 7
                height: 7
                radius: 3.5
                color: !modelData.probe
                  ? Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.35)
                  : (modelData.probe.success ? "#8acb88" : "#ff7777")
              }

              Text {
                Layout.fillWidth: true
                textFormat: Text.PlainText
                text: root.isolateBidi(modelData.label)
                color: Commons.Color.popups.text
                opacity: modelData.kind === "header" ? 0.78 : 1.0
                font.family: Style.font.family
                font.pixelSize: modelData.kind === "header" ? Style.font.caption : Style.font.body
                font.bold: modelData.kind === "header" || modelData.itemId === root.value
                elide: Text.ElideRight
                horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
              }

              Text {
                visible: modelData.kind === "header"
                textFormat: Text.PlainText
                text: "(" + modelData.count + ")"
                color: Commons.Color.popups.text
                opacity: 0.55
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }

              Text {
                visible: modelData.kind === "item" && !!modelData.probe && modelData.probe.success && modelData.probe.latency_ms > 0
                textFormat: Text.PlainText
                text: modelData.probe ? (String(modelData.probe.latency_ms) + " ms") : ""
                color: "#8acb88"
                opacity: 0.85
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }

              Text {
                font.family: Commons.Style.font.family
                visible: modelData.kind === "item" && modelData.itemId === root.value
                text: "✓"
                color: Commons.Color.accent
                font.bold: true
                font.pixelSize: Style.font.caption
              }
            }
          }
        }
      }

      Text {
        visible: !root.rows.length
        Layout.fillWidth: true
        Layout.topMargin: 8
        Layout.bottomMargin: 8
        textFormat: Text.PlainText
        text: root.emptyText
        color: Commons.Color.popups.text
        opacity: 0.6
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
        horizontalAlignment: Text.AlignHCenter
      }
    }
  }
}
