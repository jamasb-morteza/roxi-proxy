import QtQuick
import Quickshell
import "native/views" as NativeViews

ShellRoot {
  id: root
  property bool hidden: false
  QtObject {
    id: shellStub
    function hide(id) {
      root.hidden = id === "jamasb.app-proxy"
      panel.close()
      Qt.callLater(() => Qt.quit())
    }
  }
  NativeViews.LaunchRecoveryPanel {
    id: panel
    shell: shellStub
    windowEnabled: false
  }
  Component.onCompleted: {
    panel.open(Quickshell.env("ROXI_TEST_PAYLOAD"))
    const expected = Quickshell.env("ROXI_EXPECT_PROFILE")
    if (!panel.opened || panel.requestId !== JSON.parse(Quickshell.env("ROXI_TEST_PAYLOAD")).request_id
        || panel.selectedProfileId !== expected || panel.profiles.length !== 2) {
      console.error("ROXI_FAIL recovery payload was not loaded correctly")
      Qt.quit()
      return
    }
    panel.resolve(Quickshell.env("ROXI_TEST_SELECTION"))
  }
  Timer {
    interval: 12000
    running: true
    onTriggered: { console.error("ROXI_FAIL recovery response timed out"); Qt.quit() }
  }
}
