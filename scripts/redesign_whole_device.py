"""Apply the shared Whole Device panel redesign to source or a staged legacy widget."""
from pathlib import Path
import sys

def once(s, old, new):
    if s.count(old)!=1:
        raise ValueError(f"Unexpected widget structure: {old[:80]!r}")
    return s.replace(old,new,1)

def merge(s):
    s=once(s,'import "native/views" as NativeViews\n','import "native/views" as NativeViews\nimport "whole-device" as Device\nimport "whole-device/Policy.js" as DevicePolicy\n')
    if 'property var lastProbes:' not in s:
        s=once(s,'  property var cores: []','  property var cores: []\n  property var lastProbes: ({})')
    s=once(s,'  property bool deviceAdvanced: false','''  property bool deviceAdvanced: false
  property string deviceError: ""
  property bool deviceAuto: false
  property string deviceGroup: ""
  property double deviceClock: Date.now()/1000
  readonly property var deviceCandidates: profiles.filter(p => !deviceGroup || p.group === deviceGroup)
  readonly property var deviceBest: DevicePolicy.best(deviceCandidates,lastProbes,history,deviceClock)
  readonly property var deviceChoice: deviceAuto ? deviceBest : deviceCandidates.find(p => p.id === systemProxy.currentValue)
  readonly property var deviceSample: DevicePolicy.latest(deviceCandidates.find(p=>p.id===systemProxy.currentValue),lastProbes,history)
  readonly property bool deviceBusy: worker.running || probeWorker.running || connectAfterSave
  readonly property string deviceHint: !tunLoaded ? "Refresh to load saved connections." :
      !deviceCandidates.length ? "Import a connection in the Connections tab first." :
      deviceAuto && !deviceBest ? "No successful probe in the last 5 minutes. Select a connection and run Probe." :
      !deviceChoice ? "Select a connection." :
      bypassIran.checked && !tunStatus.rulesUpdated ? "Download Iran routing lists in Advanced first." :
      routingMode.value === "include" && !includeEditor.text.split("\\n").some(line=>line.trim() && !line.trim().startsWith("#")) ? "Add at least one Include rule in Advanced." : ""
  Timer {
    interval: 1000; repeat: true; running: root.opened && root.activeTab === 2
    triggeredOnStart: true
    onTriggered: root.deviceClock=Date.now()/1000
  }
  function probeDevice() {
    const candidate=systemProxy.currentIndex>=0 ? deviceCandidates.find(p=>p.id===systemProxy.currentValue) : null
    if (!candidate || deviceBusy) return
    probeWorker.profileId=candidate.id
    probeWorker.command=[decodeURIComponent(Qt.resolvedUrl("proxyctl").toString().replace(/^file:\\/\\//,"")), "probe", candidate.id]
    probeWorker.running=true
  }''')
    s=once(s,'    if (worker.running || systemProxy.currentIndex < 0) return\n    connectAfterSave = connect\n    invoke("tun-save", [], JSON.stringify({profile: systemProxy.currentValue, mode: routingMode.value,','''    if (deviceBusy || !deviceChoice || !tunLoaded || (connect && deviceHint)) return
    deviceError = ""
    connectAfterSave = connect
    invoke("tun-save", [], JSON.stringify({profile: deviceChoice.id, mode: routingMode.value,''')
    s=once(s,'    operation = action\n','    operation = action\n    if (action.startsWith("tun-") || action === "iran-update") deviceError = ""\n')
    s=once(s,'      if (root.modalOperation(root.operation)) panel.open = true','      if (root.modalOperation(root.operation) || root.operation === "tun-setup") panel.open = true')
    s=once(s,'          root.status = response.error\n','''          root.status = response.error
          if (root.operation.startsWith("tun-") || root.operation === "iran-update") {
            root.deviceError = response.error || "Device operation failed."
            Qt.callLater(() => { if (!tunPoll.running && !worker.running) tunPoll.running = true })
          }
''')
    s=once(s,'          root.tunStatus = response.tunStatus','          root.tunStatus = response.tunStatus\n          root.lastProbes = response.lastProbes || root.lastProbes')
    s=once(s,'            root.tunLoaded = true','            root.deviceGroup = ""\n            root.tunLoaded = true')
    s=once(s,'        root.status = strings.t("failed")\n        root.connectAfterSave = false','''        root.status = strings.t("failed")
        if (root.operation.startsWith("tun-") || root.operation === "iran-update") root.deviceError = "Device operation returned no valid result. Refresh to check actual status."
        root.connectAfterSave = false''')
    s=once(s,'      try { root.tunStatus = JSON.parse(tunOutput.text).tunStatus || root.tunStatus } catch (_) {}','''      try {
        const response=JSON.parse(tunOutput.text)
        if (!response.ok || response.tunStatus?.known !== true) throw new Error("status unavailable")
        root.tunStatus=response.tunStatus
      } catch (_) { root.tunStatus=Object.assign({},root.tunStatus,{known:false,active:false}) }''')
    # Preserve routing controls and IDs. Move routing mode to the visible area.
    start=s.index('          RowLayout {\n            Layout.fillWidth: true\n            Label {\n              Layout.fillWidth: true\n              text: root.tunStatus.active ? "Device connection enabled"')
    end=s.index('          Ui.Toggle {\n            id: bypassIran',start)
    s=s[:start]+'''          Device.StatusCard {
            status:root.tunStatus
            busy:root.deviceBusy
            operation:root.connectAfterSave || worker.running ? root.operation : ""
            error:root.deviceError
            canConnect:!root.deviceHint && root.tunStatus.known===true
            connectHint:root.deviceHint
            onConnectRequested:root.saveDeviceConnection(true)
            onDisconnectRequested:root.invoke("tun-off", [])
            onSetupRequested:root.invoke("tun-setup", [])
            onRefreshRequested:{root.deviceError="";root.invoke("list", [])}
          }
          Label {text:"Proxy connection";font.bold:true}
          RowLayout {
            Layout.fillWidth:true
            Action {text:"Manual";selected:!root.deviceAuto;enabled:!root.deviceBusy;onClicked:root.deviceAuto=false}
            Action {text:"Automatic · last probe";selected:root.deviceAuto;enabled:!root.deviceBusy;onClicked:root.deviceAuto=true}
          }
          Ui.Dropdown {
            Layout.fillWidth:true
            label:"Proxy group"
            value:root.deviceGroup
            options:[{value:"",label:"All connections"}].concat(Object.keys(root.groups.profiles || {}).map(id=>({value:id,label:root.groups.profiles[id]})))
            onChanged:function(selected){root.deviceGroup=selected}
            enabled:!root.deviceBusy
          }
          Selection {
            id:systemProxy
            model:root.deviceCandidates
            triggerLabel:currentText || "No connections"
            enabled:!root.deviceBusy
          }
          Label {
            Layout.fillWidth:true
            visible:root.deviceAuto
            text:root.deviceBest ? "Best recent result: "+root.deviceBest.label : "No fresh successful result. Probe a connection below."
            color:root.deviceBest?Commons.Color.accent:Commons.Color.popups.text
            font.pixelSize:Style.font.caption
          }
          RowLayout {
            Layout.fillWidth:true
            Label {
              Layout.fillWidth:true
              text:root.deviceSample ? (root.deviceSample.success ? "Selected proxy probe: "+root.deviceSample.latency_ms+" ms" : "Last proxy probe: failed")+" · "+Qt.formatDateTime(new Date(root.deviceSample.checked_at*1000),"HH:mm:ss") : "Last proxy probe: not checked"
              font.pixelSize:Style.font.caption
              opacity:0.8
            }
            Action {Layout.fillWidth:false;text:probeWorker.running?"Checking…":"Probe selected";enabled:!root.deviceBusy&&systemProxy.currentIndex>=0;onClicked:root.probeDevice()}
          }
          Label {Layout.fillWidth:true;text:"Automatic uses successful saved probes no older than 5 minutes. A proxy probe is not a whole-device check.";font.pixelSize:Style.font.caption;opacity:0.7}
          Ui.PanelSeparator { Layout.fillWidth: true }
          Ui.Dropdown {
            id:routingMode
            Layout.fillWidth:true
            label:"Routing mode"
            options:[{value:"global",label:"Global · proxy by default"},{value:"include",label:"Include only · direct by default"}]
            value:"global"
            enabled:!root.deviceBusy
            onChanged:function(selected){value=selected}
          }
          Label {
            Layout.fillWidth:true
            text:routingMode.value==="global"?"Private networks and configured exclusions bypass the proxy.":"Only destinations in the Include list use the proxy. Add them in Advanced."
            font.pixelSize:Style.font.caption;opacity:0.75
          }
          Action {
            visible:root.tunStatus.active
            text:"Apply new connection / routing settings"
            enabled:!root.deviceBusy&&!root.deviceHint
            onClicked:root.saveDeviceConnection(true)
          }
          Action {
            text:root.deviceAdvanced?"▾ Advanced settings":"▸ Advanced settings"
            leftAlign:true
            onClicked:root.deviceAdvanced=!root.deviceAdvanced
          }
          ColumnLayout {
            Layout.fillWidth:true
            visible:root.deviceAdvanced
            enabled:!root.deviceBusy
            spacing:Style.space(8)
            Action {
              visible:root.tunStatus.installed
              text:"Update TUN support"
              onClicked:root.invoke("tun-setup", [])
            }
            Label {Layout.fillWidth:true;text:"Local networks bypass the proxy by default. Include rules override exclusions.";font.pixelSize:Style.font.caption;opacity:0.7}
'''+s[end:]
    s=s.replace('enabled: !worker.running && systemProxy.currentIndex >= 0\n            onClicked: root.saveDeviceConnection(false)','enabled: !root.deviceBusy && !!root.deviceChoice\n            onClicked: root.saveDeviceConnection(false)',1)
    return s

if __name__=="__main__":
    path=Path(sys.argv[1])
    path.write_text(merge(path.read_text()))
