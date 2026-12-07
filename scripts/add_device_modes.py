"""Checked source/installed-widget additive transform for two connection modes."""
from pathlib import Path

def once(s,a,b):
    if s.count(a)!=1: raise ValueError("Unexpected source anchor: "+a[:80])
    return s.replace(a,b,1)

def backend(s):
    s=once(s,"import system_tun\n","import system_tun\nimport desktop_proxy\n")
    s=once(s,'return {"tunStatus": system_tun.status()}','return {"tunStatus": system_tun.status(), "desktopProxy": desktop_proxy.status()}')
    s=once(s,'    if action == "tun-on":\n        if not system_tun.status()["installed"]:', '''    if action == "desktop-on":
        with (ROOT / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            desktop_proxy.preflight()
            tun = system_tun.status()
            if not tun["known"] or tun["serviceActive"] or tun["interfaceUp"]:
                raise ValueError("Disconnect whole-device mode first.")
            state = json.loads(state_file.read_text())
            pid = argv[0]
            if pid not in state["profiles"]:
                raise ValueError("Select a saved connection.")
            port = runtime_proxy(pid, state["profiles"][pid])
            return {"message": desktop_proxy.start(pid, port)}
    if action == "desktop-off":
        return {"message": desktop_proxy.stop()}
    if action == "tun-on":
        desktop = desktop_proxy.status()
        if not desktop["known"] or desktop["managed"] or desktop["conflict"]:
            raise ValueError("Disconnect desktop proxy mode first.")
        tun = system_tun.status()
        if tun["updateRequired"]:
            raise ValueError("Update TUN support in Advanced before connecting (IPv6 compatibility fix).")
        if not tun["ipv6Known"]:
            raise ValueError("Host IPv6 policy is inconsistent.")
        if not tun["installed"]:''')
    s=once(s,'return {"cores": core_manager.status(), "tunStatus": system_tun.status(),','return {"cores": core_manager.status(), "tunStatus": system_tun.status(), "desktopProxy": desktop_proxy.status(),')
    s=once(s,'        elif action == "remove-proxy":\n            pid = argv[0]','''        elif action == "remove-proxy":
            pid = argv[0]
            if desktop_proxy.status()["profile"] == pid:
                raise ValueError("Disconnect desktop proxy before removing this connection.")''')
    s=once(s,"def main(args):","def _main(args):")
    s=once(s,"def _main(args):",'''def main(args):
    if args and args[0] in {"tun-on", "tun-off", "desktop-on", "desktop-off"}:
        ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
        with (ROOT/"device-mode.lock").open("a") as lock:
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("Another device connection operation is running.") from None
            return _main(args)
    return _main(args)


def _main(args):''')
    return s

def widget(s):
    s=once(s,'  property bool deviceAuto: false','''  property bool deviceAuto: false
  property string deviceMode: "desktop"
  property var desktopProxy: ({known:false,available:false,managed:false,active:false,conflict:false,profile:"",error:""})
  readonly property bool tunInUse: !!tunStatus.serviceActive || !!tunStatus.interfaceUp
  readonly property bool deviceModeLocked: deviceBusy || tunInUse || desktopProxy.managed
  readonly property var deviceStatus: deviceMode==="tun" ? tunStatus : ({
    known:desktopProxy.known, installed:desktopProxy.available, active:desktopProxy.active,
    serviceActive:desktopProxy.managed, interfaceUp:desktopProxy.active,
    serviceState:desktopProxy.managed&&!desktopProxy.active?"failed":"inactive",
    updateRequired:false
  })
  function syncDeviceMode() {
    if (tunInUse) deviceMode="tun"
    else if (desktopProxy.managed) deviceMode="desktop"
  }''')
    s=once(s,'      bypassIran.checked && !tunStatus.rulesUpdated ?', '''      deviceMode==="desktop" ? (!desktopProxy.known ? "Refresh desktop proxy status." : desktopProxy.conflict ? desktopProxy.error : tunInUse ? "Disconnect whole-device mode first." : "") :
      desktopProxy.managed || desktopProxy.conflict ? "Disconnect desktop proxy first." :
      bypassIran.checked && !tunStatus.rulesUpdated ?''')
    s=once(s,'    deviceError = ""\n    connectAfterSave = connect','''    deviceError = ""
    if (deviceMode==="desktop") {
      if (connect) invoke("desktop-on",[deviceChoice.id])
      return
    }
    connectAfterSave = connect''')
    s=s.replace('action.startsWith("tun-") || action === "iran-update"','action.startsWith("tun-") || action.startsWith("desktop-") || action === "iran-update"')
    s=s.replace('root.operation.startsWith("tun-") || root.operation === "iran-update"','root.operation.startsWith("tun-") || root.operation.startsWith("desktop-") || root.operation === "iran-update"')
    s=once(s,'          root.tunStatus = response.tunStatus','          root.tunStatus = response.tunStatus\n          root.desktopProxy = response.desktopProxy\n          root.syncDeviceMode()')
    s=once(s,'        root.tunStatus=response.tunStatus','        root.tunStatus=response.tunStatus\n        root.desktopProxy=response.desktopProxy\n        root.syncDeviceMode()')
    s=once(s,'if (!response.ok || response.tunStatus?.known !== true) throw new Error("status unavailable")','if (!response.ok || !response.tunStatus || !response.desktopProxy) throw new Error("status unavailable")')
    s=once(s,'      } catch (_) { root.tunStatus=Object.assign({},root.tunStatus,{known:false,active:false}) }','      } catch (_) { root.tunStatus=Object.assign({},root.tunStatus,{known:false,active:false});root.desktopProxy=Object.assign({},root.desktopProxy,{known:false,active:false}) }')
    marker='          GridLayout {\n            Layout.fillWidth:true\n            columns:width>=600?2:1'
    s=once(s,marker,'''          Device.ModePicker {
            Layout.fillWidth:true
            mode:root.deviceMode
            locked:root.deviceModeLocked
            onModeRequested:function(mode){root.deviceMode=mode;root.deviceError=""}
          }
'''+marker)
    s=once(s,'                status:root.tunStatus','                status:root.deviceStatus\n                mode:root.deviceMode')
    s=once(s,'                error:root.deviceError','                error:root.deviceError || (root.deviceMode==="desktop"?root.desktopProxy.error:"")')
    s=once(s,'                canConnect:!root.deviceHint && root.tunStatus.known===true','                canConnect:!root.deviceHint && root.deviceStatus.known===true')
    s=once(s,'                onDisconnectRequested:root.invoke("tun-off", [])','                onDisconnectRequested:root.invoke(root.deviceMode==="tun"?"tun-off":"desktop-off", [])')
    s=once(s,'                    label:"Route traffic"','                    visible:root.deviceMode==="tun"\n                    label:"Route traffic"')
    s=once(s,'                    text:routingMode.value==="global"?','                    visible:root.deviceMode==="tun"\n                    text:routingMode.value==="global"?')
    s=once(s,'                    visible:root.tunStatus.active','                    visible:root.deviceMode==="tun"&&root.tunStatus.active')
    s=once(s,'            text:root.deviceAdvanced?"▾ Advanced settings"','            visible:root.deviceMode==="tun"\n            text:root.deviceAdvanced?"▾ Advanced settings"')
    s=once(s,'            visible:root.deviceAdvanced\n','            visible:root.deviceMode==="tun"&&root.deviceAdvanced\n')
    return s
