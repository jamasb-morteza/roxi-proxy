import QtQuick
import Quickshell
import Quickshell.Wayland

ShellRoot {
  id: root
  PanelWindow {
    id: testBarWindow
    anchors { top: true; left: true; right: true }
    height: 26
    visible: true
    color: "transparent"
    exclusionMode: ExclusionMode.Ignore
    WlrLayershell.namespace: "roxiproxy-scroll-test-bar"
    WlrLayershell.layer: WlrLayer.Top
    Loader {
      id: widgetLoader
      width: item?.implicitWidth || 27
      height: item?.implicitHeight || 26
      source: Qt.resolvedUrl("BarWidget.qml")
      onLoaded: if (item) item.bar = null
    }
  }
  Timer {
    interval: 1200
    running: true
    onTriggered: {
      const widget = widgetLoader.item
      if (!widget || typeof widget.openFilePicker !== "function" || typeof widget.openFolderPicker !== "function") {
        console.error("ROXI_FAIL native file picker actions were not loaded")
      } else if (widget.localFilePath(Qt.resolvedUrl("file:///tmp/QA%20export.json")) !== "/tmp/QA export.json"
                 || widget.localFilePath("https://example.invalid/file") !== "") {
        console.error("ROXI_FAIL picker URL conversion")
      } else {
        widget.apps = [{id: "scroll-fixture", label: "Scroll fixture", routing: {configuredMode: "automatic"}}]
        widget.profiles = [{id: "fixture-profile", label: "Fixture profile"}]
        widget.appAdvanced = true
        widget.lastAppProbes = ({"scroll-fixture": {
          supported: true,
          success: true,
          message: "Fixture connectivity check",
          transport: "SOCKS5",
          targets: Array.from({length: 24}, (_, index) => ({
            name: "fixture-target-" + index,
            success: true,
            http_status: 200,
            latency_ms: 25
          }))
        }})
        widget.open()
      }
    }
  }
  Timer {
    interval: 2500
    running: true
    onTriggered: {
      const widget = widgetLoader.item
      if (!widget) {
        console.error("ROXI_FAIL bar widget unavailable during scroll check")
      } else if (!widget.appPanelBodyClips || widget.appPanelFittedContentHeight > widget.appPanelAvailableCardHeight + 1) {
        console.error("ROXI_FAIL outer panel body is not clipped within its fitted card: bodyClip=" +
          widget.appPanelBodyClips + " card=" + widget.appPanelFittedContentHeight +
          " available=" + widget.appPanelAvailableCardHeight + " body=" +
          widget.appPanelBodyHeight + "/" + widget.appPanelBodyImplicitHeight)
      } else if (widget.appDetailsViewportHeight <= 0 || widget.appDetailsContentHeight <= widget.appDetailsViewportHeight) {
        console.error("ROXI_FAIL app details did not create a scroll viewport: " +
          widget.appDetailsViewportHeight + "/" + widget.appDetailsContentHeight)
      } else if (widget.appDetailsViewportBottomInRow > widget.appsRowHeight) {
        console.error("ROXI_FAIL app details viewport escaped apps row: " +
          widget.appDetailsViewportBottomInRow + "/" + widget.appsRowHeight)
      } else if (!widget.appDetailsViewportClips) {
        console.error("ROXI_FAIL app details viewport wrapper does not clip overflow")
      } else if (!widget.appDetailsScrollClips || widget.appDetailsScrollableContent.height !== widget.appDetailsViewportHeight) {
        console.error("ROXI_FAIL bounded details Flickable does not match and clip its viewport: flickable=" +
          widget.appDetailsScrollableContent.height + " viewport=" + widget.appDetailsViewportHeight +
          " clip=" + widget.appDetailsScrollClips)
      } else if (widget.appDetailsContentItem.parent !== widget.appDetailsScrollableContent.contentItem) {
        console.error("ROXI_FAIL details content is not inside the bounded Flickable content item")
      } else {
        widget.appDetailsScrollableContent.contentY = widget.appDetailsContentHeight - widget.appDetailsViewportHeight
        Qt.callLater(() => {
          const flickable = widget.appDetailsScrollableContent
          const contentItemY = flickable.contentItem.y
          const contentTopInViewport = contentItemY + widget.appDetailsContentItem.y
          const contentBottomInViewport = contentTopInViewport + widget.appDetailsContentItem.height
          if (widget.appDetailsContentY <= 0 || Math.abs(contentItemY + widget.appDetailsContentY) > 1 ||
              contentBottomInViewport > widget.appDetailsViewportHeight + 1 ||
              widget.appDetailsContentItem.y < 0) {
            console.error("ROXI_FAIL oversized content did not scroll inside the bounded viewport: contentY=" +
              widget.appDetailsContentY + " contentItemY=" + contentItemY + " contentTop=" +
              contentTopInViewport + " contentBottom=" + contentBottomInViewport +
              " viewport=" + widget.appDetailsViewportHeight + " childY=" + widget.appDetailsContentItem.y +
              " childHeight=" + widget.appDetailsContentItem.height)
          } else {
            console.log("ROXI_PASS app details scroll viewport: viewport=" +
              widget.appDetailsViewportHeight + " content=" + widget.appDetailsContentHeight +
              " contentY=" + widget.appDetailsContentY + " contentItemY=" + contentItemY +
              " viewportClip=" + widget.appDetailsViewportClips +
              " flickableClip=" + widget.appDetailsScrollClips +
              " scrolledContentTop=" + contentTopInViewport + " scrolledContentBottom=" + contentBottomInViewport +
              " viewportBottom=" + widget.appDetailsViewportBottomInRow + " rowHeight=" + widget.appsRowHeight +
              " bodyClip=" + widget.appPanelBodyClips + " cardHeight=" + widget.appPanelFittedContentHeight +
              " body=" + widget.appPanelBodyHeight + "/" + widget.appPanelBodyImplicitHeight)
          }
          Qt.quit()
        })
        return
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
