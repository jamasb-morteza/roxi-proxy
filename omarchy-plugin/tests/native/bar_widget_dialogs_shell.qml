import QtQuick
import Quickshell

ShellRoot {
  id: root
  Loader {
    id: widgetLoader
    source: Qt.resolvedUrl("BarWidget.qml")
    onLoaded: if (item) item.bar = null
  }
  Timer {
    interval: 1200
    running: true
    onTriggered: {
      const widget = widgetLoader.item
      if (!widget || typeof widget.openFilePicker !== "function" || typeof widget.openFolderPicker !== "function") {
        console.error("ROXI_FAIL native file picker actions were not loaded")
      } else {
        console.log("ROXI_PASS native file and folder dialogs compiled")
      }
      Qt.quit()
    }
  }
  Timer {
    interval: 10000
    running: true
    onTriggered: { console.error("ROXI_FAIL bar widget load timed out"); Qt.quit() }
  }
}
