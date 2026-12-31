import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import qs.Ui as Ui
import "native/handlers" as NativeHandlers
import "native/views" as NativeViews
import "native/actions/ReadProfiles.js" as ReadProfilesAction
import "native/dto/ProfileInventory.js" as ProfileInventoryDto
import "native/actions/ReadGroups.js" as ReadGroupsAction
import "native/actions/ManageGroups.js" as ManageGroupsAction
import "native/dto/GroupInventory.js" as GroupInventoryDto
import "native/actions/ReadCorePolicyStatus.js" as ReadCorePolicyStatusAction
import "native/dto/CorePolicyStatus.js" as CorePolicyStatusDto
import "native/actions/ManageCoreApplications.js" as ManageCoreAppsAction
import "native/dto/CoreApplications.js" as CoreAppsDto
import "native/actions/ImportLinks.js" as ImportLinksAction
import "native/dto/LinkImport.js" as LinkImportDto
import "native/dto/Connections.js" as ConnectionsDto
import "whole-device" as Device
import "whole-device/Policy.js" as DevicePolicy

BarWidget {
  id: root
  moduleName: "jamasb.app-proxy"
  implicitWidth: icon.implicitWidth
  implicitHeight: icon.implicitHeight
  readonly property bool opened: panel.open
  property var profiles: []
  property var apps: []
  property var installed: []
  property string newlyAddedApp: ""
  readonly property var availableApps: installed.filter(item => !apps.some(appItem => appItem.id === item.id))
  property var coreSavedApps: []
  property var coreAvailableApps: []
  property var coreAppGroups: ({})
  property var coreAppGroupMeta: ({})
  property bool coreAppsInitialized: false
  property string coreAppsError: ""
  property var linkImportPreview: null
  property string linkImportSource: ""
  property string linkImportFile: ""
  property string linkImportLabel: ""
  property string linkImportClient: ""
  property string linkImportClientPath: ""
  property string linkImportError: ""
  function clearLinkImport() {
    linkImportPreview = null
    linkImportSource = ""
    linkImportFile = ""
    linkImportLabel = ""
    linkImportClient = ""
    linkImportClientPath = ""
    linkImportError = ""
  }
  function previewCoreClient(client, path) {
    if (coreLinkImportProc.running) return
    const home = Quickshell.env("HOME") ?? ""
    const cleanPath = String(path || "").trim()
    const argv = ImportLinksAction.clientCommand(home, "preview", client, cleanPath || undefined)
    if (!argv.length) {
      linkImportError = "Invalid import request."
      return
    }
    linkImportPreview = null
    linkImportError = ""
    linkImportSource = ""
    linkImportFile = ""
    linkImportLabel = ""
    linkImportClient = client
    linkImportClientPath = cleanPath
    coreLinkImportProc.op = "preview"
    coreLinkImportProc.stdinPayload = ""
    coreLinkImportProc.stdinEnabled = false
    coreLinkImportProc.command = argv
    coreLinkImportProc.running = true
  }
  function previewCoreLinks(source, filePath, label) {
    if (coreLinkImportProc.running) return
    const home = Quickshell.env("HOME") ?? ""
    const cleanFile = String(filePath || "").trim()
    const cleanLabel = String(label || "").trim()
    if (!cleanFile && !LinkImportDto.sourceWithinLimit(source)) {
      linkImportError = "No valid connection link found."
      return
    }
    const argv = ImportLinksAction.command(home, "preview", {
      file: cleanFile || undefined,
      label: cleanLabel || undefined
    })
    if (!argv.length) {
      linkImportError = "Invalid link import request."
      return
    }
    linkImportPreview = null
    linkImportError = ""
    linkImportSource = cleanFile ? "" : String(source)
    linkImportFile = cleanFile
    linkImportLabel = cleanLabel
    linkImportClient = ""
    linkImportClientPath = ""
    coreLinkImportProc.op = "preview"
    coreLinkImportProc.stdinPayload = cleanFile ? "" : String(source)
    coreLinkImportProc.stdinEnabled = !cleanFile
    coreLinkImportProc.command = argv
    coreLinkImportProc.running = true
  }
  function applyCoreLinks() {
    if (coreLinkImportProc.running || !linkImportPreview) return
    const home = Quickshell.env("HOME") ?? ""
    const argv = linkImportClient
      ? ImportLinksAction.clientCommand(home, "apply", linkImportClient, linkImportClientPath || undefined, linkImportPreview.review_token, true)
      : ImportLinksAction.command(home, "apply", {
          file: linkImportFile || undefined,
          label: linkImportLabel || undefined,
          reviewToken: linkImportPreview.review_token,
          consent: true
        })
    if (!argv.length) {
      linkImportError = "Invalid review confirmation."
      return
    }
    const useStdin = !linkImportClient && !linkImportFile
    coreLinkImportProc.op = "apply"
    coreLinkImportProc.stdinPayload = useStdin ? linkImportSource : ""
    coreLinkImportProc.stdinEnabled = useStdin
    coreLinkImportProc.command = argv
    coreLinkImportProc.running = true
  }
  function importLinksFromClipboard() {
    clipboardReader.clear()
    clipboardReader.paste()
    const text = String(clipboardReader.text || "")
    clipboardReader.clear()
    if (!text.trim()) {
      linkImportError = "Clipboard is empty. Copy a connection link first."
      return
    }
    previewCoreLinks(text, "", "")
  }
  TextInput {
    id: clipboardReader
    visible: false
    echoMode: TextInput.Password
  }
  readonly property var effectiveApps: coreAppsInitialized ? coreSavedApps.map(item => ({
    id: item.id,
    label: item.label,
    icon: item.icon,
    group: item.groupId,
    revision: item.revision,
    coreManaged: true,
    profile: item.individualPolicy?.profile_id || "",
    effectiveProfile: item.effectivePolicy?.profile_id || "",
    routing: {
      configuredMode: item.individualPolicy?.mode || "legacy",
      effectiveMode: item.effectivePolicy?.mode || "unknown",
      policySource: item.effectivePolicy?.source || "none",
      profile: item.effectivePolicy?.profile_id || "",
      electron: item.individualPolicy?.compatibility || item.effectivePolicy?.compatibility || "auto",
      routingReason: ""
    },
    detection: item.runtime || { runtime: "unknown", confidence: "unknown", evidence: [], warnings: [] }
  })) : apps
  readonly property var effectiveAvailableApps: coreAppsInitialized ? coreAvailableApps : availableApps
  readonly property var effectiveAppGroups: coreAppsInitialized ? coreAppGroups : (groups.apps || ({}))
  readonly property var effectiveAppGroupSettings: {
    if (!coreAppsInitialized) return appGroupSettings
    const out = {}
    for (const gid of Object.keys(coreAppGroupMeta)) {
      const p = coreAppGroupMeta[gid]?.policy
      if (p?.profile_id) {
        out[gid] = { profile: p.profile_id, electron: p.compatibility || "auto", revision: coreAppGroupMeta[gid].revision }
      }
    }
    return out
  }
  function coreAppForId(id) {
    if (!id) return null
    const raw = String(id)
    const norm = (raw.startsWith("desktop:") || raw.startsWith("exec:")) ? raw : ("desktop:" + raw)
    return coreSavedApps.find(a => a.id === raw || a.id === norm) || null
  }
  function coreAppGroupForId(id) {
    if (!id) return null
    return coreAppGroupMeta[String(id)] || null
  }
  function refreshCoreApps() {
    if (coreAppsListProc.running) return
    const argv = ManageCoreAppsAction.listCommand(Quickshell.env("HOME") ?? "", true)
    if (!argv.length) return
    coreAppsListProc.command = argv
    coreAppsListProc.running = true
  }
  function runCoreAppMutation(op, request, okMsg, errMsg) {
    if (coreAppMutProc.running) return
    const argv = ManageCoreAppsAction.mutationCommand(Quickshell.env("HOME") ?? "", op, request, true)
    if (!argv.length) {
      root.status = errMsg || "Could not update app in Rust Core."
      return
    }
    coreAppMutProc.op = op
    coreAppMutProc.okMsg = okMsg || "Updated app in Rust Core."
    coreAppMutProc.errMsg = errMsg || "Could not update app in Rust Core."
    coreAppMutProc.command = argv
    coreAppMutProc.running = true
  }
  function isolateBidi(value) { return "\u2068" + String(value || "") + "\u2069" }
  function addApplication(id) {
    if (worker.running || coreAppMutProc.running || !effectiveAvailableApps.some(item => item.id === id)) return
    addAppPopover.close()
    newlyAddedApp = id
    if (coreAppsInitialized) {
      runCoreAppMutation("add", {id: id}, "Added application to Rust Core.", "Could not add application to Rust Core.")
      return
    }
    invoke("add-app", [id])
  }
  property var cores: []
  property var lastProbes: ({})
  property var lastAppProbes: ({})
  property string checkingAppId: ""
  property var engineRuntime: ({known: false, connections: {}, engines: {}})
  Timer {
    interval: 3000
    repeat: true
    running: root.opened && (root.activeTab === 1 || root.activeTab === 3)
    triggeredOnStart: true
    onTriggered: {
      if (enginePoll.running) return
      const home = Quickshell.env("HOME") ?? ""
      if (!home.startsWith("/")) return
      enginePoll.command = [home.replace(/\/$/, "") + "/.local/bin/roxiproxy", "connections", "--json"]
      enginePoll.running = true
    }
  }
  Process {
    id: enginePoll
    stdout: StdioCollector { id: engineOutput; waitForEnd: true }
    onExited: function(code, status) {
      const decoded = ConnectionsDto.decode(engineOutput.text, code, status, null)
      if (decoded.error) {
        root.engineRuntime = ({known: false, connections: {}, engines: {}})
        return
      }
      const connections = {}
      const engines = {}
      for (const c of decoded.connections) {
        const running = c.phase === "endpoint_verified" || c.phase === "starting"
        connections[c.identity.profile_id] = {
          running: running,
          phase: c.phase,
          engine: c.engine,
          protocol: c.protocol,
          listener_observed: c.listener_observed
        }
        if (running) engines[c.engine] = (engines[c.engine] || 0) + 1
      }
      root.engineRuntime = ({known: true, connections: connections, engines: engines})
    }
  }
  property var tunStatus: ({active: false, installed: false, rulesUpdated: 0})
  property bool tunLoaded: false
  property bool legacyRoutingOpen: false
  property bool appAdvanced: false
  property bool groupAdvanced: false
  property bool connectionAdvanced: false
  property bool deviceAdvanced: false
  property string deviceError: ""
  property bool deviceAuto: false
  property string deviceMode: "desktop"
  property var desktopProxy: ({known:false,available:false,managed:false,active:false,conflict:false,profile:"",error:""})
  property var coreDesktopProxy: ({known:false,available:false,managed:false,active:false,conflict:false,profile_id:"",instance_id:"",port:null,backend:"rust_core",error:""})
  readonly property var effectiveDesktopProxy: coreDesktopProxy.managed ? ({
    known: coreDesktopProxy.known,
    available: coreDesktopProxy.available,
    managed: true,
    active: coreDesktopProxy.active,
    conflict: coreDesktopProxy.conflict,
    profile: coreDesktopProxy.profile_id,
    error: coreDesktopProxy.error
  }) : desktopProxy
  readonly property bool tunInUse: !!tunStatus.serviceActive || !!tunStatus.interfaceUp
  readonly property bool deviceModeLocked: deviceBusy || tunInUse || effectiveDesktopProxy.managed
  readonly property var deviceStatus: deviceMode==="tun" ? tunStatus : ({
    known:effectiveDesktopProxy.known, installed:effectiveDesktopProxy.available, active:effectiveDesktopProxy.active,
    serviceActive:effectiveDesktopProxy.managed, interfaceUp:effectiveDesktopProxy.active,
    serviceState:effectiveDesktopProxy.managed&&!effectiveDesktopProxy.active?"failed":"inactive",
    updateRequired:false
  })
  function syncDeviceMode() {
    if (tunInUse) deviceMode="tun"
    else if (effectiveDesktopProxy.managed) deviceMode="desktop"
  }
  property string deviceGroup: ""
  property double deviceClock: Date.now()/1000
  readonly property var deviceCandidates: (deviceMode === "desktop" ? connectionListItems : profiles).filter(p => !deviceGroup || p.group === deviceGroup)
  readonly property var deviceBest: DevicePolicy.best(deviceCandidates,lastProbes,history,deviceClock)
  readonly property var deviceChoice: deviceAuto ? deviceBest : deviceCandidates.find(p => p.id === systemProxy.currentValue)
  readonly property var deviceSample: DevicePolicy.latest(deviceCandidates.find(p=>p.id===systemProxy.currentValue),lastProbes,history)
  readonly property bool deviceBusy: worker.running || probeWorker.running || appProbeWorker.running || coreProbeProc.running || coreDesktopProxyProc.running || connectAfterSave
  readonly property string deviceHint: !tunLoaded ? "Refresh to load saved connections." :
      !deviceCandidates.length ? "Import a connection in the Connections tab first." :
      deviceAuto && !deviceBest ? "No successful probe in the last 5 minutes. Select a connection and run Probe." :
      !deviceChoice ? "Select a connection." :
      deviceMode==="desktop" ? (!effectiveDesktopProxy.known ? "Refresh desktop proxy status." : effectiveDesktopProxy.conflict ? effectiveDesktopProxy.error : tunInUse ? "Disconnect whole-device mode first." : "") :
      effectiveDesktopProxy.managed || effectiveDesktopProxy.conflict ? "Disconnect desktop proxy first." :
      bypassIran.checked && !tunStatus.rulesUpdated ? "Download Iran routing lists in Advanced first." :
      routingMode.value === "include" && !includeEditor.text.split("\n").some(line=>line.trim() && !line.trim().startsWith("#")) ? "Add at least one Include rule in Advanced." : ""
  Timer {
    interval: 1000; repeat: true; running: root.opened && root.activeTab === 2
    triggeredOnStart: true
    onTriggered: root.deviceClock=Date.now()/1000
  }
  function probeDevice() {
    const candidate=systemProxy.currentIndex>=0 ? deviceCandidates.find(p=>p.id===systemProxy.currentValue) : null
    if (!candidate || deviceBusy) return
    const coreMatch = root.selectedCoreMatchForProfile(candidate.id)
    if (coreMatch) { root.probeCoreProfile(coreMatch, candidate.id); return }
    probeWorker.profileId=candidate.id
    probeWorker.command=[decodeURIComponent(Qt.resolvedUrl("proxyctl").toString().replace(/^file:\/\//,"")), "probe", candidate.id]
    probeWorker.running=true
  }
  property bool connectAfterSave: false
  property string importMethod: "link"
  property bool legacySubscriptionOpen: false
  property string pendingFilePurpose: ""
  property string pendingFileEngine: ""
  property string pendingFolderAction: ""
  property bool restorePanelAfterPicker: false
  property bool pickingSshKey: false
  function modeValue(value) { return value === undefined || value === null || value === "auto" ? "auto" : String(value) }
  readonly property var launchModes: [
    {value: "auto", label: "Automatic (recommended)"},
    {value: "false", label: "Standard compatibility"},
    {value: "true", label: "Electron compatibility"}
  ]
  function coreDesktopProxyAction(action, item) {
    if (coreDesktopProxyProc.running) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    const bin = home.replace(/\/$/, "") + "/.local/bin/roxiproxy"
    coreDesktopProxyProc.action = action
    if (action === "on" && item) {
      coreDesktopProxyProc.command = [bin, "desktop-proxy", "on", item.id, "--revision", String(item.revision), "--consent", "--json"]
    } else if (action === "off") {
      coreDesktopProxyProc.command = [bin, "desktop-proxy", "off", "--consent", "--json"]
    } else {
      return
    }
    deviceError = ""
    coreDesktopProxyProc.running = true
  }
  function refreshCoreDesktopProxyStatus() {
    if (coreDesktopProxyPoll.running) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    coreDesktopProxyPoll.command = [home.replace(/\/$/, "") + "/.local/bin/roxiproxy", "desktop-proxy", "status", "--json"]
    coreDesktopProxyPoll.running = true
  }
  function saveDeviceConnection(connect) {
    if (deviceBusy || !deviceChoice || !tunLoaded || (connect && deviceHint)) return
    deviceError = ""
    if (deviceMode==="desktop") {
      if (connect) {
        if (deviceChoice.coreOnly) {
          coreDesktopProxyAction("on", deviceChoice)
        } else {
          const coreMatch = coreProfiles.find(p => p.id === deviceChoice.id) ||
            coreProfiles.find(p => String(p.label || "").trim().toLowerCase() === String(deviceChoice.label || "").trim().toLowerCase())
          if (coreMatch) coreDesktopProxyAction("on", coreMatch)
          else invoke("desktop-on",[deviceChoice.id])
        }
      }
      return
    }
    connectAfterSave = connect
    invoke("tun-save", [], JSON.stringify({profile: deviceChoice.id, mode: routingMode.value,
      iran: bypassIran.checked, include: includeEditor.text, exclude: excludeEditor.text}))
  }

  function modalOperation(action) {
    return action === "tun-on" || action === "tun-off"
  }

  function localFilePath(url) {
    const value = String(url)
    return value.startsWith("file:///") ? decodeURIComponent(value.slice(7)) : ""
  }

  function openFilePicker(purpose, engine) {
    if (nativeFilePickerProc.running) return
    restorePanelAfterPicker = restorePanelAfterPicker || panel.open
    panel.open = false
    pendingFilePurpose = purpose
    pendingFileEngine = engine || ""
    const args = ["/usr/bin/omarchy-file-select", "--title",
      purpose === "core" ? "Select connection core executable" : "Select proxy export file"]
    if (purpose !== "core") args.push("--extensions", "json txt conf")
    nativeFilePickerProc.command = args
    nativeFilePickerProc.running = true
  }

  function openFolderPicker(action) {
    if (nativeFolderPickerProc.running) return
    restorePanelAfterPicker = restorePanelAfterPicker || panel.open
    panel.open = false
    pendingFolderAction = action
    nativeFolderPickerProc.command = ["/usr/bin/omarchy-file-select", "--directory", "--title",
      action === "throne"
        ? "Select Throne data or installation folder"
        : "Select v2rayN data or installation folder"]
    nativeFolderPickerProc.running = true
  }

  property string status: ""
  property string operation: ""
  property int activeTab: 0
  property bool legacyRefreshNeeded: false
  property string secretInput: ""
  readonly property var selectedApp: selectedAppGroup ? undefined : effectiveApps.find(item => item.id === app.currentValue)
  readonly property var selectedAppProbe: selectedApp ? (lastAppProbes[selectedApp.id] || null) : null
  readonly property int appDetailsViewportHeight: appDetailsViewport.height
  readonly property int appDetailsContentHeight: appDetailsScroll.contentHeight
  readonly property int appDetailsContentY: appDetailsScroll.contentY
  readonly property real appDetailsViewportBottomInRow: appDetailsViewport.mapToItem(appsRow, 0, appDetailsViewport.height).y
  readonly property int appsRowHeight: appsRow.height
  readonly property bool appDetailsViewportClips: appDetailsViewport.clip
  readonly property bool appDetailsScrollClips: appDetailsScroll.clip
  readonly property alias appDetailsScrollableContent: appDetailsScroll
  readonly property alias appDetailsContentItem: appDetailsContent
  readonly property bool appPanelBodyClips: body.clip
  readonly property real appPanelBodyHeight: body.height
  readonly property real appPanelBodyImplicitHeight: body.implicitHeight
  readonly property real appPanelFittedContentHeight: panel.contentHeight
  readonly property real appPanelAvailableCardHeight: panel.availableCardHeight
  readonly property bool hasPair: !!selectedApp && profile.currentIndex >= 0

  property var coreLaunchers: []
  function coreLauncherForApp(appId) {
    if (!appId) return null
    const norm = String(appId).indexOf("desktop:") === 0 ? String(appId) : ("desktop:" + String(appId))
    return coreLaunchers.find(entry => entry.application_id === norm) || null
  }
  function selectedCoreMatchForProfile(profileValue) {
    const target = root.connectionListItems.find(p => p.id === profileValue)
    return target?.coreOnly
      ? target
      : (root.coreProfiles.find(p => p.id === profileValue) ||
         root.coreProfiles.find(p => String(p.label || "").trim().toLowerCase() === String(target?.label || "").trim().toLowerCase()) ||
         null)
  }
  readonly property var selectedCoreLauncher: coreLauncherForApp(app.currentValue)
  readonly property bool savedCoreLauncherChoice: {
    if (!selectedCoreLauncher || !selectedCoreLauncher.on_disk_matches) return false
    const coreMatch = selectedCoreMatchForProfile(profile.currentValue)
    return !!coreMatch &&
      selectedCoreLauncher.profile_id === coreMatch.id &&
      selectedCoreLauncher.electron_mode === electron.value
  }
  readonly property bool savedAppChoice: savedCoreLauncherChoice || (
    selectedApp?.routing?.configuredMode === "application_proxy" && !!selectedApp?.effectiveProfile &&
    selectedApp.effectiveProfile === profile.currentValue &&
    modeValue(selectedApp?.routing?.electron ?? selectedApp?.electron) === electron.value
  )
  readonly property bool savedGroupChoice: !!effectiveAppGroupSettings[selectedAppGroup]?.profile &&
    effectiveAppGroupSettings[selectedAppGroup].profile === groupProxy.currentValue &&
    modeValue(effectiveAppGroupSettings[selectedAppGroup].electron) === groupElectron.value

  function restoreSavedChoice() {
    if (selectedAppGroup) {
      const rule = effectiveAppGroupSettings[selectedAppGroup]
      groupProxy.currentValue = rule?.profile || connectionListItems[0]?.id || ""
      groupElectron.value = modeValue(rule?.electron)
    } else if (selectedApp) {
      profile.currentValue = selectedApp.effectiveProfile || selectedApp.profile || connectionListItems[0]?.id || ""
      electron.value = modeValue(selectedApp?.routing?.electron ?? selectedApp.electron)
    }
  }

  property var groups: ({apps: {}, profiles: {}})
  property string selectedAppGroup: ""
  property string selectedProxyGroup: ""
  property var appGroupSettings: ({})
  property var subscriptions: ({})
  property bool manageAppGroups: false
  property bool manageProxyGroups: false

  function groupOptions(collection, filter) {
    const options = [{value: "", label: "Ungrouped"}]
    const entries = groups[collection] || {}
    for (const id of Object.keys(entries)) options.push({value: id, label: entries[id]})
    return options
  }

  onSelectedAppGroupChanged: {
    const rule = appGroupSettings[selectedAppGroup]
    groupProxy.currentValue = rule?.profile || root.profiles[0]?.id || ""
    groupElectron.value = modeValue(rule?.electron)
    groupAdvanced = false
  }

  property string selectedProxyId: ""
  property bool coreProfileDetailsExpanded: false
  property var coreProfiles: []
  property var coreProfilesAccum: []
  property var coreProfilesAfter: null
  property int coreProfilesPages: 0
  property string coreProfilesError: ""
  property var coreGroups: []
  property var coreGroupsAccum: []
  property var coreGroupsAfter: null
  property int coreGroupsPages: 0
  property string coreGroupsError: ""
  property var coreGroupMoveQueue: []
  property bool coreGroupMoveFailed: false
  property string coreGroupMoveItemLabel: ""
  property string coreGroupMoveTargetLabel: ""
  property string coreGroupMutSuccessMsg: ""
  property string coreGroupMutErrorMsg: ""
  property var coreWholeDeviceStatus: null
  property int coreSavedAppsCount: -1
  function coreGroupForProfileId(profileId) {
    for (const g of coreGroups) {
      if (Array.isArray(g.members) && g.members.indexOf(profileId) >= 0) return g
    }
    return null
  }
  function legacyGroupIdForLabel(label) {
    const target = String(label || "").trim().toLowerCase()
    if (!target) return ""
    const base = groups.profiles || {}
    for (const k of Object.keys(base)) {
      if (String(base[k] || "").trim().toLowerCase() === target) return k
    }
    return ""
  }
  function coreGroupIdForListGroup(groupKey) {
    if (!groupKey || groupKey === "__rust_core") return ""
    if (groupKey.startsWith("__core_grp:")) return groupKey.slice(11)
    const label = String(groups.profiles?.[groupKey] || "").trim().toLowerCase()
    if (!label) return null
    for (const g of coreGroups) {
      if (String(g.label || "").trim().toLowerCase() === label) return g.id
    }
    return null
  }
  readonly property var legacyProfileLabels: {
    const map = {}
    for (const item of profiles) {
      map[String(item.label || "").trim().toLowerCase()] = true
    }
    return map
  }
  readonly property var coreOnlyProfiles: {
    const out = []
    for (const p of coreProfiles) {
      const lbl = String(p.label || "").trim().toLowerCase()
      if (!profiles.some(x => x.id === p.id) && !legacyProfileLabels[lbl]) {
        const cg = coreGroupForProfileId(p.id)
        const legId = cg ? legacyGroupIdForLabel(cg.label) : ""
        const groupKey = cg ? (legId ? legId : ("__core_grp:" + cg.id)) : "__rust_core"
        out.push({
          id: p.id,
          label: p.label,
          group: groupKey,
          coreGroupId: cg ? cg.id : "",
          coreGroupLabel: cg ? cg.label : "",
          coreOnly: true,
          revision: p.revision,
          engine: p.engine,
          protocol: p.protocol,
          transport: p.transport,
          security: p.security,
          has_credential: p.has_credential
        })
      }
    }
    return out
  }
  readonly property var connectionListItems: coreOnlyProfiles.concat(profiles)
  readonly property var connectionListGroups: {
    const out = {}
    if (coreOnlyProfiles.some(p => p.group === "__rust_core")) out["__rust_core"] = "Saved in Core"
    const base = groups.profiles || {}
    for (const k of Object.keys(base)) out[k] = base[k]
    for (const g of coreGroups) {
      const key = "__core_grp:" + g.id
      if (!legacyGroupIdForLabel(g.label)) {
        out[key] = g.label
      }
    }
    return out
  }
  readonly property var coreProfileGroupOptions: {
    const opts = [{value: "", label: "No group (Saved in Core)"}]
    for (const g of coreGroups) opts.push({value: g.id, label: root.isolateBidi(g.label)})
    return opts
  }
  readonly property var selectedProxy: selectedProxyGroup ? undefined : profiles.find(item => item.id === selectedProxyId)
  readonly property var selectedCoreProfile: selectedProxyGroup ? undefined : coreOnlyProfiles.find(item => item.id === selectedProxyId)
  function refreshCoreProfiles() {
    if (coreListProc.running) return
    coreProfilesAccum = []
    coreProfilesAfter = null
    coreProfilesPages = 0
    coreProfilesError = ""
    const argv = ReadProfilesAction.command(Quickshell.env("HOME") ?? "", null)
    if (!argv.length) return
    coreListProc.command = argv
    coreListProc.running = true
  }
  function refreshCoreGroups() {
    if (coreGroupsProc.running) return
    coreGroupsAccum = []
    coreGroupsAfter = null
    coreGroupsPages = 0
    coreGroupsError = ""
    const argv = ReadGroupsAction.command(Quickshell.env("HOME") ?? "", null)
    if (!argv.length) return
    coreGroupsProc.command = argv
    coreGroupsProc.running = true
  }
  function refreshCorePolicyStatus() {
    const home = Quickshell.env("HOME") ?? ""
    if (!coreWholeDeviceProc.running) {
      const argv = ReadCorePolicyStatusAction.wholeDeviceCommand(home)
      if (argv.length) {
        coreWholeDeviceProc.command = argv
        coreWholeDeviceProc.running = true
      }
    }
    if (!coreAppsCountProc.running) {
      const argv = ReadCorePolicyStatusAction.savedAppsCommand(home)
      if (argv.length) {
        coreAppsCountProc.command = argv
        coreAppsCountProc.running = true
      }
    }
  }
  function runNextCoreGroupMove() {
    if (coreGroupMutProc.running) return
    if (!coreGroupMoveQueue.length) {
      const failed = coreGroupMoveFailed
      const itemLabel = coreGroupMoveItemLabel
      const targetLabel = coreGroupMoveTargetLabel
      coreGroupMoveFailed = false
      coreGroupMoveItemLabel = ""
      coreGroupMoveTargetLabel = ""
      if (failed) {
        root.status = "Could not update group in Rust Core."
      } else {
        root.status = targetLabel
          ? "Moved \"" + itemLabel + "\" to " + targetLabel + "."
          : "Removed \"" + itemLabel + "\" from its group."
      }
      root.refreshCoreGroups()
      root.refreshCoreProfiles()
      return
    }
    const step = coreGroupMoveQueue[0]
    coreGroupMoveQueue = coreGroupMoveQueue.slice(1)
    const home = Quickshell.env("HOME") ?? ""
    const argv = ManageGroupsAction.command(home, step.op, step.request, true)
    if (!argv.length) {
      coreGroupMoveFailed = true
      coreGroupMoveQueue = []
      runNextCoreGroupMove()
      return
    }
    coreGroupMutProc.stepOp = step.op
    coreGroupMutProc.stepReq = step.request
    coreGroupMutProc.command = argv
    coreGroupMutProc.running = true
  }
  function assignCoreProfileToGroup(item, targetCoreGroupId) {
    if (!item || coreGroupMutProc.running || coreGroupMoveQueue.length || coreDeleteProc.running) return
    const currentGroup = coreGroupForProfileId(item.id)
    const targetGroup = targetCoreGroupId ? coreGroups.find(g => g.id === targetCoreGroupId) : null
    if (targetCoreGroupId && !targetGroup) {
      root.status = "That group is not available in Rust Core."
      return
    }
    if ((currentGroup?.id || "") === (targetGroup?.id || "")) return
    const queue = []
    if (currentGroup) {
      const remaining = (currentGroup.members || []).filter(m => m !== item.id).slice().sort()
      queue.push({op: "replace-members", request: {id: currentGroup.id, revision: currentGroup.revision, members: remaining}})
    }
    if (targetGroup) {
      const next = (targetGroup.members || []).indexOf(item.id) >= 0
        ? targetGroup.members.slice().sort()
        : (targetGroup.members || []).concat([item.id]).sort()
      queue.push({op: "replace-members", request: {id: targetGroup.id, revision: targetGroup.revision, members: next}})
    }
    coreGroupMoveFailed = false
    coreGroupMoveItemLabel = item.label || ""
    coreGroupMoveTargetLabel = targetGroup ? targetGroup.label : ""
    coreGroupMoveQueue = queue
    runNextCoreGroupMove()
  }
  function runCoreGroupAction(op, request, successMessage, errorMessage) {
    if (coreGroupMutProc.running || coreGroupMoveQueue.length || coreDeleteProc.running || coreRenameProc.running) return
    const home = Quickshell.env("HOME") ?? ""
    const argv = ManageGroupsAction.command(home, op, request, true)
    if (!argv.length) {
      root.status = errorMessage || "Could not update group in Rust Core."
      return
    }
    coreGroupMutSuccessMsg = successMessage || "Updated group in Rust Core."
    coreGroupMutErrorMsg = errorMessage || "Could not update group in Rust Core."
    coreGroupMutProc.stepOp = op
    coreGroupMutProc.stepReq = request
    coreGroupMutProc.command = argv
    coreGroupMutProc.running = true
  }
  function renameCoreProfile(item, newLabel) {
    const trimmed = String(newLabel || "").trim()
    if (!item || !trimmed || coreRenameProc.running || coreDeleteProc.running || coreGroupMutProc.running) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    coreRenameProc.targetId = item.id
    coreRenameProc.newLabel = trimmed
    coreRenameProc.command = [
      home.replace(/\/$/, "") + "/.local/bin/roxiproxy",
      "profile", "rename", item.id,
      "--revision", String(item.revision),
      "--label", trimmed,
      "--consent", "--json"
    ]
    coreRenameProc.running = true
  }
  function deleteCoreProfile(item) {
    if (!item || coreDeleteProc.running || coreRenameProc.running) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    coreDeleteProc.targetId = item.id
    coreDeleteProc.command = [home.replace(/\/$/, "") + "/.local/bin/roxiproxy",
      "profile", "delete", item.id, "--revision", String(item.revision), "--consent", "--json"]
    coreDeleteProc.running = true
  }
  function probeCoreProfile(item, displayId) {
    if (!item || coreProbeProc.running || coreDeleteProc.running || coreRenameProc.running) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    coreProbeProc.targetId = displayId || item.id
    coreProbeProc.command = [home.replace(/\/$/, "") + "/.local/bin/roxiproxy",
      "probe-profile", item.id, "--revision", String(item.revision), "--consent", "--json"]
    coreProbeProc.running = true
  }
  property int proxyPage: 0
  property var pendingListDeletion: null
  function requestListDeletion(collection, kind, id, anchor) {
    if (!id || worker.running || coreDeleteProc.running || coreRenameProc.running || coreAppMutProc.running || (collection === "profiles" && probeWorker.running)) return
    const isCoreGroup = collection === "profiles" && kind === "group" && String(id).startsWith("__core_grp:")
    const coreGrp = isCoreGroup ? coreGroups.find(g => ("__core_grp:" + g.id) === id) : null
    const coreAppGrp = collection === "apps" && kind === "group" ? coreAppGroupForId(id) : null
    const coreAppItem = collection === "apps" && kind !== "group" && coreAppsInitialized ? coreAppForId(id) : null
    const sourceList = collection === "apps" ? effectiveApps : connectionListItems
    const item = kind === "group" ? null : sourceList.find(x => x.id === id)
    const name = isCoreGroup ? coreGrp?.label : (coreAppGrp ? coreAppGrp.label : (kind === "group" ? groups[collection]?.[id] : item?.label))
    if (!name) return
    if (!anchor) return
    deletionPopover.close()
    pendingListDeletion = {
      collection: collection,
      kind: kind,
      id: id,
      name: name,
      coreOnly: !!item?.coreOnly,
      coreGroupId: coreGrp ? coreGrp.id : "",
      coreAppGroupId: coreAppGrp ? coreAppGrp.id : "",
      coreAppId: coreAppItem ? coreAppItem.id : "",
      revision: coreGrp ? coreGrp.revision : (coreAppGrp ? coreAppGrp.revision : (coreAppItem ? coreAppItem.revision : (item?.revision || 0)))
    }
    const point = anchor.mapToItem(body, 0, 0)
    const inset = Style.space(4)
    const gap = Style.space(6)
    const right = point.x + anchor.width
    deletionPopover.x = Math.max(inset, Math.min(body.width - deletionPopover.width - inset,
      right + gap + deletionPopover.width <= body.width ? right + gap : right - deletionPopover.width))
    const below = point.y + anchor.height + gap
    deletionPopover.y = Math.max(inset, Math.min(body.height - deletionPopover.height - inset,
      below + deletionPopover.height <= body.height ? below : point.y - deletionPopover.height - gap))
    deletionPopover.open()
  }
  function confirmListDeletion() {
    const request = pendingListDeletion
    if (!request || worker.running || coreDeleteProc.running || coreRenameProc.running || coreAppMutProc.running || (request.collection === "profiles" && probeWorker.running)) return
    deletionPopover.close()
    pendingListDeletion = null
    if (request.coreOnly) {
      deleteCoreProfile(request)
      return
    }
    if (request.coreAppGroupId) {
      if (root.selectedAppGroup === request.coreAppGroupId) root.selectedAppGroup = ""
      runCoreAppMutation(
        "group-delete",
        {id: request.coreAppGroupId, revision: request.revision},
        "Deleted app group \"" + request.name + "\" from Rust Core.",
        "Could not delete app group from Rust Core."
      )
      return
    }
    if (request.coreAppId) {
      runCoreAppMutation(
        "remove",
        {id: request.coreAppId, revision: request.revision},
        "Removed \"" + request.name + "\" from Rust Core.",
        "Could not remove app from Rust Core."
      )
      return
    }
    if (request.coreGroupId) {
      if (root.selectedProxyGroup === request.id) root.selectedProxyGroup = ""
      runCoreGroupAction(
        "delete",
        {id: request.coreGroupId, revision: request.revision},
        "Deleted group \"" + request.name + "\" from Rust Core.",
        "Could not delete group from Rust Core."
      )
      return
    }
    if (request.kind === "group") {
      invoke("group-delete", [request.collection, request.id])
    } else {
      if (request.collection === "profiles" && selectedProxyId === request.id) monitoring = false
      invoke(request.collection === "apps" ? "remove-app" : "remove-proxy", [request.id])
    }
  }
  onProxyPageChanged: { deletionPopover.close(); if (proxyPage !== 2) clearLinkImport() }
  onSelectedProxyGroupChanged: deletionPopover.close()
  onActiveTabChanged: {
    deletionPopover.close(); addAppPopover.close()
    if (root.opened) {
      if (root.activeTab === 0) root.refreshCoreApps()
      if (root.activeTab === 0 || root.activeTab === 2) root.refreshCorePolicyStatus()
      if (root.activeTab === 1) { root.refreshCoreProfiles(); root.refreshCoreGroups() }
      else if (root.activeTab === 3) {
        nativeEngines.refresh()
        if (coreStatusToggle.expanded) nativeCore.refresh()
      }
      else if (root.legacyRefreshNeeded && !worker.running) {
        root.legacyRefreshNeeded = false
        root.invoke("list", [])
      }
    }
  }
  property bool monitoring: false
  property var history: ({})
  property string configText: ""
  readonly property var samples: history[selectedProxyId] || []
  readonly property var lastSample: lastProbes[selectedProxyId] || (samples.length ? samples[samples.length - 1] : null)
  readonly property var latencyBins: {
    const bins = [0, 0, 0, 0, 0]
    for (const sample of samples) {
      if (!sample.success || sample.latency_ms === null) continue
      const ms = sample.latency_ms
      bins[ms < 100 ? 0 : ms < 300 ? 1 : ms < 600 ? 2 : ms < 1000 ? 3 : 4]++
    }
    return bins
  }

  onSelectedProxyIdChanged: {
    deletionPopover.close()
    monitoring = false
    connectionAdvanced = false
    coreProfileDetailsExpanded = false
    configText = ""
    if (proxyPage === 1) proxyPage = 0
    renameField.text = selectedProxy?.label || ""
  }

  function probe() {
    if (!selectedProxy || probeWorker.running || coreProbeProc.running || appProbeWorker.running || worker.running) return
    const coreMatch = root.selectedCoreMatchForProfile(selectedProxyId)
    if (coreMatch) { root.probeCoreProfile(coreMatch, selectedProxyId); return }
    probeWorker.profileId = selectedProxyId
    probeWorker.command = [decodeURIComponent(Qt.resolvedUrl("proxyctl").toString().replace(/^file:\/\//, "")), "probe", selectedProxyId]
    probeWorker.running = true
  }

  function probeSelectedApplication() {
    if (!selectedApp || appProbeWorker.running || coreProbeProc.running || probeWorker.running) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    checkingAppId = selectedApp.id
    appProbeWorker.appId = selectedApp.id
    appProbeWorker.command = [
      home.replace(/\/$/, "") + "/.local/bin/roxiproxy",
      "probe-app", selectedApp.id, "--json"
    ]
    appProbeWorker.running = true
  }

  Timer {
    interval: 10000
    repeat: true
    running: root.monitoring && root.opened && root.activeTab === 1
    onTriggered: root.probe()
  }

  Process {
    id: appProbeWorker
    property string appId: ""
    stdout: StdioCollector { id: appProbeOutput }
    onExited: {
      const key = appId
      checkingAppId = ""
      let sample
      try {
        const response = JSON.parse(appProbeOutput.text)
        sample = response?.data?.sample || response?.sample || {
          supported: true, success: false, status: "failed",
          checked_at: Date.now() / 1000, latency_ms: null,
          message: response?.error?.message || response?.error || "Application route check failed.",
          route_mode: "unknown", route_source: "core", transport: "unavailable",
          targets: []
        }
      } catch (_) {
        sample = {
          supported: true, success: false, status: "failed",
          checked_at: Date.now() / 1000, latency_ms: null,
          message: "Application route check returned an invalid response.",
          route_mode: "unknown", route_source: "unknown", transport: "unavailable",
          targets: []
        }
      }
      root.lastAppProbes = Object.assign({}, root.lastAppProbes, {[key]: sample})
      root.status = sample.message || "Application route check completed."
    }
  }

  Process {
    id: probeWorker
    property string profileId: ""
    stdout: StdioCollector { id: probeOutput }
    onExited: {
      let sample
      try {
        const response = JSON.parse(probeOutput.text)
        sample = response.sample || {success: false, latency_ms: null, checked_at: Date.now() / 1000, message: response.error || "Check failed"}
      } catch (_) {
        sample = {success: false, latency_ms: null, checked_at: Date.now() / 1000, message: "Check failed"}
      }
      const updated = Object.assign({}, root.history)
      updated[profileId] = (updated[profileId] || []).concat([sample]).slice(-30)
      root.history = updated
      root.lastProbes = Object.assign({}, root.lastProbes, {[profileId]: sample})
    }
  }

  onSelectedAppChanged: {
    electron.value = modeValue(selectedApp?.routing?.electron ?? selectedApp?.electron)
    if (selectedApp) profile.currentValue = selectedApp.effectiveProfile || selectedApp.profile || root.profiles[0]?.id || ""
  }

  function close() { deletionPopover.close(); addAppPopover.close(); clearLinkImport(); panel.open = false; configText = ""; pendingListDeletion = null }
  function open() {
    tunLoaded = false
    panel.open = true
    legacyRefreshNeeded = false
    refreshCoreProfiles()
    refreshCoreGroups()
    refreshCoreApps()
    refreshCorePolicyStatus()
    refreshCoreDesktopProxyStatus()
    refreshCoreLaunchers()
    if (root.activeTab === 3) {
      nativeEngines.refresh()
      if (coreStatusToggle.expanded) nativeCore.refresh()
    } else {
      invoke("list", [])
    }
  }
  function invoke(action, args, input) {
    if (worker.running || appProbeWorker.running) return
    operation = action
    if (action.startsWith("tun-") || action.startsWith("desktop-") || action === "iran-update") deviceError = ""
    if (modalOperation(action) || action === "core-install" || action === "tun-setup") panel.open = false
    secretInput = input || ""
    worker.command = [decodeURIComponent(Qt.resolvedUrl("proxyctl").toString().replace(/^file:\/\//, "")), action].concat(args)
    worker.running = true
  }
  function pair(action) {
    const coreMatch = selectedCoreMatchForProfile(profile.currentValue)
    if (action === "once" && coreMatch) {
      launchAppViaCore(app.currentValue, coreMatch, electron.value)
      return
    }
    if (action === "default" && coreMatch) {
      installCoreLauncher(app.currentValue, coreMatch, electron.value)
      return
    }
    invoke(action, [app.currentValue, profile.currentValue, electron.value])
  }
  function refreshCoreLaunchers() {
    if (coreLaunchersPoll.running) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    coreLaunchersPoll.command = [home.replace(/\/$/, "") + "/.local/bin/roxiproxy", "app-launcher", "status", "--json"]
    coreLaunchersPoll.running = true
  }
  function installCoreLauncher(appId, coreItem, electronMode) {
    if (coreLauncherProc.running || !appId || !coreItem) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    coreLauncherProc.action = "install"
    coreLauncherProc.command = [
      home.replace(/\/$/, "") + "/.local/bin/roxiproxy",
      "app-launcher", "install", appId,
      "--profile", coreItem.id,
      "--revision", String(coreItem.revision),
      "--electron", String(electronMode || "auto"),
      "--consent", "--json"
    ]
    coreLauncherProc.running = true
  }
  function removeCoreLauncher(appId) {
    if (coreLauncherProc.running || !appId) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    coreLauncherProc.action = "remove"
    coreLauncherProc.command = [
      home.replace(/\/$/, "") + "/.local/bin/roxiproxy",
      "app-launcher", "remove", appId,
      "--consent", "--json"
    ]
    coreLauncherProc.running = true
  }
  function launchAppViaCore(appId, coreItem, electronMode) {
    if (coreAppLaunchProc.running || !appId || !coreItem) return
    const home = Quickshell.env("HOME") ?? ""
    if (!home.startsWith("/")) return
    const bin = home.replace(/\/$/, "") + "/.local/bin/roxiproxy"
    coreAppLaunchProc.command = [
      bin, "app-launch", appId,
      "--profile", coreItem.id,
      "--revision", String(coreItem.revision),
      "--electron", String(electronMode || "auto"),
      "--consent", "--json"
    ]
    root.status = "Launching via Rust Core…"
    coreAppLaunchProc.running = true
  }

  NativeHandlers.CoreBridge { id: nativeCore; externalBusy: nativeEngines.busy }
  NativeHandlers.EngineBridge { id: nativeEngines; blocked: nativeCore.localBusy || worker.running }
  NativeHandlers.ProfileInventoryBridge {
    id: nativeImportProfiles
    allowed: root.opened && root.activeTab === 1 && root.proxyPage === 2 && root.importMethod === "subscription" && !worker.running
  }
  NativeHandlers.SubscriptionImportBridge {
    id: nativeSubscriptionImport
    allowed: root.opened && root.activeTab === 1 && root.proxyPage === 2 && root.importMethod === "subscription" && !worker.running
  }
  NativeHandlers.ProfileInventoryBridge {
    id: nativeManualProfiles
    allowed: root.opened && root.activeTab === 1 && root.proxyPage === 2 && root.importMethod === "manual" && !worker.running
  }
  NativeHandlers.ManualConnectionBridge {
    id: nativeManualConnection
    allowed: (root.opened || root.pickingSshKey) && root.activeTab === 1 && root.proxyPage === 2 && root.importMethod === "manual" && !worker.running
    onCompleted: {
      if (receipt && receipt.profile && receipt.profile.id) {
        const savedId = receipt.profile.id
        root.status = "Saved \"" + (receipt.profile.spec?.label || "") + "\" to Rust Core."
        root.refreshCoreProfiles()
        root.refreshCoreGroups()
        root.selectedProxyGroup = ""
        root.selectedProxyId = savedId
        root.proxyPage = 0
      }
    }
    onBeforeKeyFilePick: {
      root.pickingSshKey = true
      root.restorePanelAfterPicker = root.restorePanelAfterPicker || panel.open
      panel.open = false
    }
    onAfterKeyFilePick: {
      root.pickingSshKey = false
      if (root.restorePanelAfterPicker) {
        root.restorePanelAfterPicker = false
        panel.open = true
      }
    }
  }

  Process {
    id: coreListProc
    stdout: StdioCollector { id: coreListOut; waitForEnd: true }
    onExited: function(code, status) {
      const decoded = ProfileInventoryDto.decode(coreListOut.text, code, status, root.coreProfilesAfter)
      if (decoded.error) {
        root.coreProfilesError = decoded.error
        return
      }
      const combined = root.coreProfilesAccum.concat(decoded.profiles)
      if (decoded.next_after !== null && root.coreProfilesPages < 4) {
        root.coreProfilesAccum = combined
        root.coreProfilesAfter = decoded.next_after
        root.coreProfilesPages += 1
        const argv = ReadProfilesAction.command(Quickshell.env("HOME") ?? "", decoded.next_after)
        if (argv.length) {
          coreListProc.command = argv
          coreListProc.running = true
          return
        }
      }
      root.coreProfiles = combined
      root.coreProfilesAccum = []
      root.coreProfilesAfter = null
      root.coreProfilesPages = 0
      root.coreProfilesError = ""
    }
  }

  Process {
    id: coreGroupsProc
    stdout: StdioCollector { id: coreGroupsOut; waitForEnd: true }
    onExited: function(code, status) {
      const decoded = GroupInventoryDto.decode(coreGroupsOut.text, code, status, root.coreGroupsAfter)
      if (decoded.error) {
        root.coreGroupsError = decoded.error
        return
      }
      const combined = root.coreGroupsAccum.concat(decoded.groups)
      if (decoded.next_after !== null && root.coreGroupsPages < 10) {
        root.coreGroupsAccum = combined
        root.coreGroupsAfter = decoded.next_after
        root.coreGroupsPages += 1
        const argv = ReadGroupsAction.command(Quickshell.env("HOME") ?? "", decoded.next_after)
        if (argv.length) {
          coreGroupsProc.command = argv
          coreGroupsProc.running = true
          return
        }
      }
      root.coreGroups = combined
      root.coreGroupsAccum = []
      root.coreGroupsAfter = null
      root.coreGroupsPages = 0
      root.coreGroupsError = ""
    }
  }

  Process {
    id: coreGroupMutProc
    property string stepOp: ""
    property var stepReq: null
    stdout: StdioCollector { id: coreGroupMutOut; waitForEnd: true }
    onExited: function(code, status) {
      const op = stepOp
      const decoded = GroupInventoryDto.decodeMutation(coreGroupMutOut.text, code, status, stepOp, stepReq)
      stepOp = ""
      stepReq = null
      if (op === "create" || op === "rename" || op === "delete") {
        const okMsg = root.coreGroupMutSuccessMsg
        const errMsg = root.coreGroupMutErrorMsg
        root.coreGroupMutSuccessMsg = ""
        root.coreGroupMutErrorMsg = ""
        if (decoded.error) {
          root.status = errMsg || "Could not update group in Rust Core."
        } else {
          root.status = okMsg || "Updated group in Rust Core."
          root.refreshCoreGroups()
          root.refreshCoreProfiles()
        }
        return
      }
      if (decoded.error) {
        root.coreGroupMoveFailed = true
        root.coreGroupMoveQueue = []
      }
      Qt.callLater(() => root.runNextCoreGroupMove())
    }
  }

  Process {
    id: coreAppsListProc
    stdout: StdioCollector { id: coreAppsListOut; waitForEnd: true }
    onExited: function(code, status) {
      const decoded = CoreAppsDto.decodeInventory(coreAppsListOut.text, code, status)
      if (decoded.error) {
        root.coreAppsError = decoded.error
        return
      }
      root.coreAppsError = ""
      root.coreAppsInitialized = decoded.initialized
      root.coreSavedApps = decoded.savedApps
      root.coreAvailableApps = decoded.availableApps
      root.coreAppGroups = decoded.groups
      root.coreAppGroupMeta = decoded.groupMeta
      if (decoded.initialized) {
        root.coreSavedAppsCount = decoded.savedApps.length
        if (root.selectedAppGroup && !decoded.groupMeta[root.selectedAppGroup]) root.selectedAppGroup = ""
        if (root.newlyAddedApp) {
          const added = decoded.savedApps.find(a => a.id === root.newlyAddedApp)
          if (added) {
            root.selectedAppGroup = ""
            app.currentValue = added.id
          }
          root.newlyAddedApp = ""
        }
      }
    }
  }

  Process {
    id: coreAppMutProc
    property string op: ""
    property string okMsg: ""
    property string errMsg: ""
    stdout: StdioCollector { id: coreAppMutOut; waitForEnd: true }
    onExited: function(code, status) {
      const decoded = CoreAppsDto.decodeMutation(coreAppMutOut.text, code, status)
      const doneOp = op
      const doneOk = okMsg
      const doneErr = errMsg
      op = ""
      okMsg = ""
      errMsg = ""
      if (decoded.error) {
        root.status = (doneErr || "Could not update app in Rust Core.") + " (" + decoded.error + ")"
        if (doneOp === "add") root.newlyAddedApp = ""
        return
      }
      root.status = doneOk || "Updated app in Rust Core."
      root.refreshCoreApps()
    }
  }

  Process {
    id: coreLinkImportProc
    property string op: ""
    property string stdinPayload: ""
    stdout: StdioCollector { id: coreLinkImportOut; waitForEnd: true }
    onStarted: {
      if (stdinPayload) {
        write(stdinPayload)
        stdinPayload = ""
      }
      stdinEnabled = false
    }
    onExited: function(code, status) {
      const doneOp = op
      op = ""
      stdinPayload = ""
      if (doneOp === "preview") {
        const decoded = LinkImportDto.decodePreview(coreLinkImportOut.text, code, status)
        if (decoded.error) {
          const missingClient = root.linkImportClient
          root.linkImportPreview = null
          root.linkImportSource = ""
          if (missingClient && (decoded.error === "PROFILE_NOT_FOUND" || decoded.error === "NOT_FOUND")) {
            root.linkImportClient = ""
            root.linkImportClientPath = ""
            root.status = "Select the " + missingClient + " data folder."
            Qt.callLater(() => root.openFolderPicker(missingClient))
            return
          }
          root.linkImportError = "Could not import (" + decoded.error + ")."
        } else {
          root.linkImportPreview = decoded.data
          root.linkImportError = ""
        }
      } else {
        const decoded = LinkImportDto.decodeReceipt(coreLinkImportOut.text, code, status, root.linkImportPreview)
        if (decoded.error) {
          root.linkImportError = "Could not save connections (" + decoded.error + ")."
        } else {
          const count = decoded.data.imported.length
          const skipped = decoded.data.skipped_repeated
          root.clearLinkImport()
          root.refreshCoreProfiles()
          root.refreshCoreGroups()
          root.proxyPage = 0
          root.status = "Saved " + count + (count === 1 ? " connection" : " connections") + " to Rust Core"
            + (skipped > 0 ? " (" + skipped + " duplicate skipped)." : ".")
        }
      }
    }
  }

  Process {
    id: coreRenameProc
    property string targetId: ""
    property string newLabel: ""
    stdout: StdioCollector { id: coreRenameOut; waitForEnd: true }
    onExited: function(code, status) {
      const label = newLabel
      targetId = ""
      newLabel = ""
      let parsed = null
      try { parsed = JSON.parse(String(coreRenameOut.text || "")) } catch (_) {}
      if (status === 0 && code === 0 && parsed?.ok === true) {
        root.status = "Renamed connection to \"" + label + "\" in Rust Core."
        root.refreshCoreProfiles()
        root.refreshCoreGroups()
      } else {
        const errCode = parsed?.error?.code || "RENAME_FAILED"
        root.status = "Could not rename connection (" + errCode + ")."
      }
    }
  }

  Process {
    id: coreWholeDeviceProc
    stdout: StdioCollector { id: coreWholeDeviceOut; waitForEnd: true }
    onExited: function(code, status) {
      const decoded = CorePolicyStatusDto.decodeWholeDevice(coreWholeDeviceOut.text, code, status)
      if (decoded) root.coreWholeDeviceStatus = decoded
    }
  }

  Process {
    id: coreAppsCountProc
    stdout: StdioCollector { id: coreAppsCountOut; waitForEnd: true }
    onExited: function(code, status) {
      const count = CorePolicyStatusDto.decodeSavedAppsCount(coreAppsCountOut.text, code, status)
      if (count >= 0) root.coreSavedAppsCount = count
    }
  }

  Process {
    id: coreDeleteProc
    property string targetId: ""
    stdout: StdioCollector { id: coreDeleteOut; waitForEnd: true }
    onExited: function(code, status) {
      if (status === 0 && code === 0) {
        if (root.selectedProxyId === targetId) root.selectedProxyId = ""
        root.status = "Deleted connection from Rust Core."
        root.refreshCoreProfiles()
        root.refreshCoreGroups()
      } else {
        root.status = "Could not delete connection from Rust Core."
      }
      targetId = ""
    }
  }

  Process {
    id: coreProbeProc
    property string targetId: ""
    stdout: StdioCollector { id: coreProbeOut; waitForEnd: true }
    onExited: function(code, status) {
      const id = targetId
      targetId = ""
      let parsed = null
      try { parsed = JSON.parse(String(coreProbeOut.text || "")) } catch (_) {}
      if (status === 0 && code === 0 && parsed?.ok === true && parsed?.data) {
        const r = parsed.data
        const sample = {
          success: r.success === true,
          latency_ms: r.latency_ms,
          checked_at: Math.floor((r.checked_at_ms || Date.now()) / 1000),
          message: r.error_code || (r.status ? "HTTP " + r.status : "")
        }
        root.lastProbes = Object.assign({}, root.lastProbes, {[id]: sample})
        root.status = sample.success
          ? "Connection works (" + sample.latency_ms + " ms via Rust Core)."
          : "Connection failed (" + (r.error_code || "unknown error") + ")."
      } else {
        const errCode = parsed?.error?.code || "PROBE_FAILED"
        const sample = {
          success: false,
          latency_ms: null,
          checked_at: Math.floor(Date.now() / 1000),
          message: errCode
        }
        root.lastProbes = Object.assign({}, root.lastProbes, {[id]: sample})
        root.status = "Connection test failed (" + errCode + ")."
      }
    }
  }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  Process {
    id: worker
    stdinEnabled: true
    stdout: StdioCollector { id: output }
    onStarted: {
      if (root.secretInput) write(root.secretInput)
      root.secretInput = ""
      stdinEnabled = false
    }
    onExited: function() {
      stdinEnabled = true
      if (root.modalOperation(root.operation) || root.operation === "tun-setup") panel.open = true
      try {
        const response = JSON.parse(output.text)
        let pickerRequested = false
        if (response.needsLocation || response.needsFolder) {
          const folderAction = response.needsLocation || response.needsFolder
          root.status = "Select the " + folderAction + " data or installation folder."
          pickerRequested = true
          Qt.callLater(() => root.openFolderPicker(folderAction))
        } else if (response.needsFile) {
          pickerRequested = true
          Qt.callLater(() => root.openFilePicker(response.needsFile.purpose || "proxy-import", response.needsFile.engine || ""))
        } else if (!response.ok) {
          root.status = response.error
          if (root.operation.startsWith("tun-") || root.operation.startsWith("desktop-") || root.operation === "iran-update") {
            root.deviceError = response.error || "Device operation failed."
            Qt.callLater(() => { if (!tunPoll.running && !worker.running) tunPoll.running = true })
          }
          root.connectAfterSave = false
          if (root.operation === "add-app" || root.operation === "list") root.newlyAddedApp = ""
        } else if (root.operation === "list") {
          const oldApp = app.currentValue
          root.groups = response.groups
          root.appGroupSettings = response.appGroupSettings
          root.subscriptions = response.subscriptions
          if (!root.groups.apps?.[root.selectedAppGroup]) root.selectedAppGroup = ""
          if (!root.groups.profiles?.[root.selectedProxyGroup]) root.selectedProxyGroup = ""
          root.apps = response.apps
          root.profiles = response.profiles
          root.installed = response.installed
          root.cores = response.cores
          root.engineRuntime = response.engineRuntime || root.engineRuntime
          root.tunStatus = response.tunStatus
          root.desktopProxy = response.desktopProxy
          root.syncDeviceMode()
          root.lastProbes = response.lastProbes || root.lastProbes
          root.lastAppProbes = response.lastAppProbes || root.lastAppProbes
          if (!root.tunLoaded) {
            systemProxy.currentValue = response.systemTun.profile || root.profiles[0]?.id || ""
            routingMode.value = response.systemTun.mode || "global"
            bypassIran.checked = !!response.systemTun.iran
            includeEditor.text = response.systemTun.include || ""
            excludeEditor.text = response.systemTun.exclude || ""
            root.deviceGroup = ""
            root.tunLoaded = true
          }
          if (!root.profiles.some(item => item.id === root.selectedProxyId) &&
              !root.coreOnlyProfiles.some(item => item.id === root.selectedProxyId))
            root.selectedProxyId = root.profiles.length ? root.profiles[0].id : ""
          renameField.text = root.selectedProxy?.label || ""
          const appIndex = app.indexOfValue(oldApp)
          if (root.newlyAddedApp && app.indexOfValue(root.newlyAddedApp) >= 0) {
            root.selectedAppGroup = ""
            app.currentValue = root.newlyAddedApp
          } else if (appIndex >= 0) app.currentValue = oldApp
          root.newlyAddedApp = ""
          root.restoreSavedChoice()
        } else if (root.operation === "tun-save" && root.connectAfterSave) {
          root.connectAfterSave = false
          Qt.callLater(() => root.invoke("tun-on", []))
        } else if (root.operation === "get-config") {
          root.configText = response.config
        } else {
          root.status = response.message || response.path || strings.t("saved")
          Qt.callLater(() => root.invoke("list", []))
        }
        if (!pickerRequested && root.restorePanelAfterPicker) {
          root.restorePanelAfterPicker = false
          panel.open = true
        }
      } catch (_) {
        if (root.restorePanelAfterPicker) {
          root.restorePanelAfterPicker = false
          panel.open = true
        }
        root.status = strings.t("failed")
        if (root.operation.startsWith("tun-") || root.operation.startsWith("desktop-") || root.operation === "iran-update") root.deviceError = "Device operation returned no valid result. Refresh to check actual status."
        root.connectAfterSave = false
      }
    }
  }

  Process {
    id: nativeFilePickerProc
    stdout: StdioCollector { id: nativeFilePickerOut; waitForEnd: true }
    onExited: function(code, status) {
      const selectedPath = (status === 0 && code === 0)
        ? String(nativeFilePickerOut.text || "").trim().split("\n")[0].trim()
        : ""
      const purpose = root.pendingFilePurpose
      const engine = root.pendingFileEngine
      root.pendingFilePurpose = ""
      root.pendingFileEngine = ""
      if (!selectedPath) {
        if (code === 1) root.status = "File selection canceled."
        else if (status !== 0 || code !== 0) root.status = "Could not open system file manager."
        if (root.restorePanelAfterPicker) { root.restorePanelAfterPicker = false; panel.open = true }
        return
      }
      if (purpose === "core") root.invoke("core-choose", [engine, selectedPath])
      else {
        importPath.text = selectedPath
        root.proxyPage = 2
        root.importMethod = "file"
        if (root.restorePanelAfterPicker) { root.restorePanelAfterPicker = false; panel.open = true }
        root.previewCoreLinks("", selectedPath, "")
      }
    }
  }

  Process {
    id: nativeFolderPickerProc
    stdout: StdioCollector { id: nativeFolderPickerOut; waitForEnd: true }
    onExited: function(code, status) {
      const selectedPath = (status === 0 && code === 0)
        ? String(nativeFolderPickerOut.text || "").trim().split("\n")[0].trim()
        : ""
      const action = root.pendingFolderAction
      root.pendingFolderAction = ""
      if (selectedPath && (action === "throne" || action === "v2rayn")) {
        root.proxyPage = 2
        root.importMethod = "existing"
        if (root.restorePanelAfterPicker) { root.restorePanelAfterPicker = false; panel.open = true }
        root.previewCoreClient(action, selectedPath)
      } else {
        if (code === 1) root.status = "Folder selection canceled."
        else if (status !== 0 || code !== 0) root.status = "Could not open system file manager."
        if (root.restorePanelAfterPicker) { root.restorePanelAfterPicker = false; panel.open = true }
      }
    }
  }

  Timer {
    interval: 3000
    repeat: true
    running: root.opened && root.activeTab === 2
    triggeredOnStart: true
    onTriggered: {
      if (!tunPoll.running && !worker.running) tunPoll.running = true
      if (!coreDesktopProxyProc.running) root.refreshCoreDesktopProxyStatus()
    }
  }
  Process {
    id: coreDesktopProxyPoll
    stdout: StdioCollector { id: coreDesktopProxyPollOut; waitForEnd: true }
    onExited: function(code, status) {
      try {
        const parsed = JSON.parse(String(coreDesktopProxyPollOut.text || ""))
        if (status === 0 && code === 0 && parsed?.ok === true && parsed?.data) {
          root.coreDesktopProxy = parsed.data
          root.syncDeviceMode()
        }
      } catch (_) {}
    }
  }
  Process {
    id: coreDesktopProxyProc
    property string action: ""
    stdout: StdioCollector { id: coreDesktopProxyProcOut; waitForEnd: true }
    onExited: function(code, status) {
      let parsed = null
      try { parsed = JSON.parse(String(coreDesktopProxyProcOut.text || "")) } catch (_) {}
      if (status === 0 && code === 0 && parsed?.ok === true && parsed?.data) {
        root.coreDesktopProxy = parsed.data
        root.syncDeviceMode()
        root.status = action === "on"
          ? "Desktop proxy enabled via Rust Core."
          : "Desktop proxy disabled and restored."
      } else {
        const msg = parsed?.error?.message || "Desktop proxy operation failed in Rust Core."
        root.deviceError = msg
        root.status = msg
      }
      action = ""
      root.refreshCoreDesktopProxyStatus()
      if (!tunPoll.running && !worker.running) tunPoll.running = true
    }
  }
  Process {
    id: coreAppLaunchProc
    stdout: StdioCollector { id: coreAppLaunchOut; waitForEnd: true }
    onExited: function(code, status) {
      let parsed = null
      try { parsed = JSON.parse(String(coreAppLaunchOut.text || "")) } catch (_) {}
      if (status === 0 && code === 0 && parsed?.ok === true && parsed?.data) {
        root.status = "Launched via Rust Core (127.0.0.1:" + parsed.data.port + ")."
      } else {
        root.status = parsed?.error?.message || "Could not launch application via Rust Core."
      }
    }
  }
  Process {
    id: coreLaunchersPoll
    stdout: StdioCollector { id: coreLaunchersPollOut; waitForEnd: true }
    onExited: function(code, status) {
      try {
        const parsed = JSON.parse(String(coreLaunchersPollOut.text || ""))
        if (status === 0 && code === 0 && parsed?.ok === true && Array.isArray(parsed.data)) {
          root.coreLaunchers = parsed.data
        }
      } catch (_) {}
    }
  }
  Process {
    id: coreLauncherProc
    property string action: ""
    stdout: StdioCollector { id: coreLauncherProcOut; waitForEnd: true }
    onExited: function(code, status) {
      let parsed = null
      try { parsed = JSON.parse(String(coreLauncherProcOut.text || "")) } catch (_) {}
      if (status === 0 && code === 0 && parsed?.ok === true) {
        root.status = action === "install"
          ? "Always-use launcher saved in Rust Core."
          : "Core launcher removed and previous entry restored."
      } else {
        root.status = parsed?.error?.message || "Could not update Core launcher."
      }
      action = ""
      root.refreshCoreLaunchers()
    }
  }
  Process {
    id: tunPoll
    command: [decodeURIComponent(Qt.resolvedUrl("proxyctl").toString().replace(/^file:\/\//, "")), "tun-status"]
    stdout: StdioCollector { id: tunOutput }
    onExited: {
      try {
        const response=JSON.parse(tunOutput.text)
        if (!response.ok || !response.tunStatus || !response.desktopProxy) throw new Error("status unavailable")
        root.tunStatus=response.tunStatus
        root.desktopProxy=response.desktopProxy
        root.syncDeviceMode()
      } catch (_) { root.tunStatus=Object.assign({},root.tunStatus,{known:false,active:false});root.desktopProxy=Object.assign({},root.desktopProxy,{known:false,active:false}) }
    }
  }

  WidgetButton {
    id: icon
    anchors.fill: parent
    bar: root.bar
    text: "󰒍"
    tooltipText: strings.t("title")
    onPressed: function(button) {
      if (button === Qt.LeftButton) root.opened ? root.close() : root.open()
    }
  }

  component Label: Text {
    textFormat: Text.PlainText
    color: Commons.Color.popups.text
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    wrapMode: Text.Wrap
  }

  component Action: Ui.Button {
    Layout.fillWidth: true
    bordered: true
    focusable: true
    foreground: Commons.Color.popups.text
    opacity: enabled ? 1 : 0.4
  }

  component Field: Ui.TextField {
    Layout.fillWidth: true
    foreground: Commons.Color.popups.text
  }

  component Editor: Controls.TextArea {
    color: Commons.Color.popups.text
    placeholderTextColor: Qt.darker(Commons.Color.popups.text, 1.6)
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    textFormat: TextEdit.PlainText
    wrapMode: TextEdit.WrapAnywhere
    selectByMouse: true
    selectionColor: Style.selectionFillFor(Commons.Color.popups.text, Commons.Color.accent)
    background: Ui.BorderSurface {
      color: Style.controlFill(parent.activeFocus, parent.hovered, Commons.Color.popups.text, Commons.Color.accent)
      borderSpec: Border.controlSpec(parent.activeFocus ? "focus" : "normal", Commons.Color.popups.text, Commons.Color.accent)
      radius: Style.cornerRadius
    }
  }

  component Selection: Ui.SearchableDropdown {
    id: choice
    property var model: []
    property alias currentValue: choice.value
    readonly property int currentIndex: model.findIndex(item => item.id === value)
    readonly property string currentText: currentIndex >= 0 ? model[currentIndex].label : ""
    function indexOfValue(key) { return model.findIndex(item => item.id === key) }
    Layout.fillWidth: true
    showLabel: false
    options: model.map(item => ({value: item.id, label: root.isolateBidi(item.label)}))
    triggerLabel: currentIndex >= 0 ? root.isolateBidi(currentText) : "Select…"
    placeholderText: "Search…"
    emptyText: "No matches"
    onChanged: function(selected) { value = selected }
    onModelChanged: {
      if (currentIndex < 0) value = model.length ? model[0].id : ""
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: icon
    bar: root.bar
    owner: root
    focusTarget: body
    yielding: worker.running && root.operation.endsWith("-choose")
    contentWidth: Style.space(900)
    contentHeight: panel.fittedContentHeight(body.implicitHeight)
    ColumnLayout {
      id: body
      width: parent.width
      spacing: Style.space(12)
      clip: true
      LayoutMirroring.enabled: Commons.I18n.rightToLeft
      LayoutMirroring.childrenInherit: true
      Keys.onEscapePressed: root.close()
      RowLayout {
        Layout.fillWidth: true
        Label {
          text: strings.t("title")
          font.pixelSize: Style.font.title
          font.bold: true
          Layout.fillWidth: true
        }
        Ui.Button {
          iconText: "󰅖"
          foreground: Commons.Color.popups.text
          focusable: true
          tooltipText: "Close"
          onClicked: root.close()
        }
      }
      RowLayout {
        Layout.fillWidth: true
        spacing: Style.space(4)
        Repeater {
          model: ["Apps", "Connections", "Whole device", "Advanced"]
          Action {
            required property int index
            required property string modelData
            text: modelData
            iconText: ["󰀻", "󰌘", "󰖟", "󰒓"][index]
            selected: root.activeTab === index
            bordered: false
            onClicked: root.activeTab = index
          }
        }
      }
      Controls.Popup {
        id: deletionPopover
        parent: body
        width: Math.min(Style.space(310), body.width - Style.space(8))
        height: implicitHeight
        padding: Style.space(12)
        modal: true
        dim: false
        focus: true
        closePolicy: Controls.Popup.CloseOnEscape | Controls.Popup.CloseOnPressOutside
        onClosed: root.pendingListDeletion = null
        onOpened: cancelDeletion.forceActiveFocus()
        background: Rectangle {
          radius: Style.cornerRadius
          color: Commons.Color.popups.background
          border.width: 1
          border.color: Commons.Color.popups.border
        }
        contentItem: ColumnLayout {
          spacing: Style.space(8)
          Label {
            Layout.fillWidth: true
            text: root.pendingListDeletion?.kind === "group" ? "Delete group?" :
              root.pendingListDeletion?.collection === "apps" ? "Remove application?" : "Delete proxy?"
            font.bold: true
            font.pixelSize: Style.font.subtitle
          }
          Label {
            Layout.fillWidth: true
            text: root.pendingListDeletion?.name || ""
            wrapMode: Text.WrapAnywhere
          }
          Label {
            Layout.fillWidth: true
            visible: root.pendingListDeletion?.kind === "group"
            text: "Members move to Ungrouped."
            opacity: 0.75
            font.pixelSize: Style.font.caption
          }
          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(6)
            Item { Layout.fillWidth: true }
            Action {
              id: cancelDeletion
              Layout.fillWidth: false
              text: "Cancel"
              onClicked: deletionPopover.close()
            }
            Action {
              Layout.fillWidth: false
              text: "Delete"
              enabled: !!root.pendingListDeletion && !worker.running &&
                (root.pendingListDeletion.collection !== "profiles" || !probeWorker.running)
              onClicked: root.confirmListDeletion()
            }
          }
        }
      }
      Controls.Popup {
        id: addAppPopover
        parent: body
        width: Math.min(Style.space(330), body.width - Style.space(8))
        height: implicitHeight
        padding: Style.space(10)
        focus: true
        modal: true
        dim: false
        closePolicy: Controls.Popup.CloseOnEscape | Controls.Popup.CloseOnPressOutside
        readonly property var matches: root.effectiveAvailableApps.filter(item => {
          const query = addAppSearch.text.trim().toLowerCase()
          return !query || item.label.toLowerCase().includes(query) || item.id.toLowerCase().includes(query)
        })
        function showPicker() {
          const pt = addAppAction.mapToItem(body, 0, 0)
          x = Math.max(Style.space(4), Math.min(body.width - width - Style.space(4), pt.x + addAppAction.width - width))
          y = Math.max(Style.space(4), Math.min(body.height - height - Style.space(4), pt.y + addAppAction.height + Style.space(5)))
          open()
        }
        onOpened: { addAppSearch.clear(); appResults.currentIndex = 0; addAppSearch.forceActiveFocus() }
        onClosed: addAppSearch.clear()
        background: Rectangle {
          radius: Style.cornerRadius
          color: Commons.Color.popups.background
          border.width: 1
          border.color: Commons.Color.popups.border
        }
        contentItem: ColumnLayout {
          spacing: Style.space(6)
          Field {
            id: addAppSearch
            placeholderText: "Search installed applications…"
            onTextChanged: appResults.currentIndex = 0
            Keys.onDownPressed: { if (appResults.count) { appResults.currentIndex = 0; appResults.forceActiveFocus() } }
            Keys.onReturnPressed: { if (appResults.count === 1) root.addApplication(addAppPopover.matches[0].id) }
            Keys.onEscapePressed: addAppPopover.close()
          }
          ListView {
            id: appResults
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(Style.space(300), count * Style.space(34))
            visible: count > 0
            clip: true
            model: addAppPopover.matches
            currentIndex: 0
            boundsBehavior: Flickable.StopAtBounds
            Controls.ScrollBar.vertical: Controls.ScrollBar { policy: Controls.ScrollBar.AsNeeded }
            Keys.onReturnPressed: { if (currentIndex >= 0 && currentIndex < count) root.addApplication(addAppPopover.matches[currentIndex].id) }
            Keys.onEscapePressed: addAppPopover.close()
            delegate: Action {
              id: installedAppRow
              required property var modelData
              required property int index
              width: appResults.width - Style.space(8)
              height: Style.space(34)
              text: ""
              Row {
                anchors.fill: parent
                anchors.leftMargin: Style.space(8)
                anchors.rightMargin: Style.space(8)
                spacing: Style.space(9)
                Image {
                  id: installedAppIcon
                  width: Style.space(22)
                  height: width
                  anchors.verticalCenter: parent.verticalCenter
                  fillMode: Image.PreserveAspectFit
                  sourceSize.width: width * 2
                  sourceSize.height: height * 2
                  asynchronous: true
                  readonly property string fallbackIcon: Quickshell.iconPath("application-x-executable", true)
                  source: {
                    const icon = installedAppRow.modelData.icon || "application-x-executable"
                    return icon.startsWith("/") ? "file://" + icon : (Quickshell.iconPath(icon, true) || fallbackIcon)
                  }
                  onStatusChanged: if (status === Image.Error && source.toString() !== fallbackIcon) source = fallbackIcon
                }
                Label {
                  width: parent.width - installedAppIcon.width - parent.spacing
                  anchors.verticalCenter: parent.verticalCenter
                  text: root.isolateBidi(installedAppRow.modelData.label)
                  horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                  wrapMode: Text.NoWrap
                  elide: Text.ElideRight
                }
              }
              leftAlign: true
              bordered: false
              focusable: false
              selected: appResults.activeFocus && appResults.currentIndex === index
              enabled: !worker.running
              onClicked: root.addApplication(modelData.id)
            }
          }
          Label {
            Layout.fillWidth: true
            visible: !appResults.count
            text: root.effectiveAvailableApps.length ? "No matching applications" : "All available applications are already added"
            font.pixelSize: Style.font.caption
            opacity: 0.7
          }
        }
      }
      Ui.PanelSeparator { Layout.fillWidth: true }
      RowLayout {
        id: appsRow
        Layout.fillWidth: true
        Layout.preferredHeight: Math.min(Style.space(490), Math.max(0, Screen.height - Style.space(220)))
        Layout.maximumHeight: Math.min(Style.space(490), Math.max(0, Screen.height - Style.space(220)))
        Layout.minimumHeight: 0
        clip: true
        spacing: Style.space(20)
        visible: root.activeTab === 0

        ColumnLayout {
          Layout.preferredWidth: Style.space(265)
          Layout.maximumWidth: Style.space(265)
          Layout.minimumWidth: Style.space(265)
          Layout.fillHeight: true
          spacing: Style.space(10)
          Ui.PanelSectionHeader { text: "Your apps"; foreground: Commons.Color.popups.text }
          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(6)
            Field { id: appSearch; placeholderText: "Find apps…" }
            Action {
              id: addAppAction
              Layout.fillWidth: false
              iconText: "󰐕"
              tooltipText: "Add application"
              bordered: false
              horizontalPadding: Style.space(6)
              enabled: !worker.running
              onClicked: addAppPopover.showPicker()
            }
            Action {
              Layout.fillWidth: false
              iconText: "󰉗"
              tooltipText: "Create group"
              bordered: false
              horizontalPadding: Style.space(6)
              selected: root.manageAppGroups
              enabled: !worker.running
              onClicked: {
                root.manageAppGroups = !root.manageAppGroups
                if (root.manageAppGroups) appGroupName.forceActiveFocus()
              }
            }
          }
          ColumnLayout {
            Layout.fillWidth: true
            visible: root.manageAppGroups
            spacing: Style.space(6)
            Field { id: appGroupName; placeholderText: "New group name" }
            RowLayout {
              Layout.fillWidth: true
              Action {
                text: "Create group"
                enabled: !worker.running && !coreAppMutProc.running && appGroupName.text.trim().length > 0
                onClicked: {
                  const label = appGroupName.text.trim()
                  if (!label) return
                  if (root.coreAppsInitialized) {
                    root.runCoreAppMutation("group-create", {label: label}, "Created app group \"" + label + "\" in Rust Core.", "Could not create app group in Rust Core.")
                  } else {
                    root.invoke("group-create", ["apps", label])
                  }
                  appGroupName.clear()
                }
              }
            }
          }

          GroupTree {
            enabled: !worker.running && !appProbeWorker.running && !coreAppMutProc.running
            deletionEnabled: !worker.running && !appProbeWorker.running && !coreAppMutProc.running
            onDeleteRequested: function(kind, id, anchor) { root.requestListDeletion("apps", kind, id, anchor) }
            onRenameRequested: function(kind, id, name) {
              deletionPopover.close()
              if (kind === "group") {
                const grp = root.coreAppGroupForId(id)
                if (grp) {
                  root.runCoreAppMutation("group-rename", {id: grp.id, revision: grp.revision, label: name}, "Renamed app group to \"" + name + "\" in Rust Core.", "Could not rename app group in Rust Core.")
                  return
                }
                root.invoke("group-rename", ["apps", id, name])
              } else {
                const ca = root.coreAppsInitialized ? root.coreAppForId(id) : null
                if (ca) {
                  root.runCoreAppMutation("rename", {id: ca.id, revision: ca.revision, label: name}, "Renamed app to \"" + name + "\" in Rust Core.", "Could not rename app in Rust Core.")
                  return
                }
                root.invoke("rename-app", [id, name])
              }
            }
            Layout.fillWidth: true
            Layout.fillHeight: true
            items: root.effectiveApps
            groups: root.effectiveAppGroups
            collection: "apps"
            lastAppProbes: root.lastAppProbes
            checkingAppId: root.checkingAppId
            search: appSearch.text
            selectedItem: root.selectedAppGroup ? "" : app.currentValue
            selectedGroup: root.selectedAppGroup || "__none"
            onItemSelected: function(id) { root.appAdvanced = false; root.selectedAppGroup = ""; app.currentValue = id }
            onGroupSelected: function(id) { root.selectedAppGroup = id }
            onMoveRequested: function(id, group) {
              const ca = root.coreAppsInitialized ? root.coreAppForId(id) : null
              if (ca) {
                root.runCoreAppMutation("group-assign", {id: ca.id, revision: ca.revision, group: group || ""}, "Moved app in Rust Core.", "Could not move app in Rust Core.")
                return
              }
              root.invoke("group-assign", ["apps", id, group])
            }
          }
          Label {
            Layout.fillWidth: true
            visible: root.coreSavedAppsCount >= 0
            text: root.coreAppsInitialized
              ? "Rust Core: " + root.coreSavedAppsCount + " saved apps"
              : "Rust Core: " + root.coreSavedAppsCount + " saved apps · live app routing pending"
            font.pixelSize: Style.font.caption
            opacity: 0.6
            wrapMode: Text.Wrap
          }
        }

        Rectangle {
          Layout.fillHeight: true
          implicitWidth: 1
          color: Commons.Color.popups.text
          opacity: 0.12
        }

        ColumnLayout {
          id: appDetailsColumn
          Layout.fillWidth: true
          Layout.fillHeight: true
          Layout.minimumHeight: 0
          Layout.maximumHeight: Math.min(Style.space(490), Math.max(0, Screen.height - Style.space(220)))
          spacing: Style.space(12)
          visible: !root.selectedAppGroup

          // Retain the selected ID across refreshes and keep it available to System routing.
          Selection { id: app; model: root.effectiveApps; visible: false }

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(12)
            Image {
              Layout.preferredWidth: Style.space(42)
              Layout.preferredHeight: Style.space(42)
              source: root.selectedApp?.icon ? Quickshell.iconPath(root.selectedApp.icon, true) : ""
              visible: source.toString() !== ""
              fillMode: Image.PreserveAspectFit
            }
            ColumnLayout {
              Layout.fillWidth: true
              spacing: Style.space(4)
              Label {
                Layout.fillWidth: true
                text: root.selectedApp?.label ? root.isolateBidi(root.selectedApp.label) : "Select an application"
                horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                font.pixelSize: Style.font.subtitle
                font.bold: true
              }
              Label {
                Layout.fillWidth: true
                text: root.selectedApp ? (root.selectedApp?.effectiveProfile ?
                  "Saved connection: " + root.isolateBidi(root.connectionListItems.find(item => item.id === root.selectedApp.effectiveProfile)?.label || "—") : "No connection assigned") : "Use + to add an application."
                horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                font.pixelSize: Style.font.caption
                opacity: 0.65
              }
            }
          }
          Ui.PanelSeparator { Layout.fillWidth: true }
          Item {
            id: appDetailsViewport
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredHeight: Style.space(280)
            Layout.minimumHeight: 0
            Layout.maximumHeight: Math.max(0, appDetailsColumn.height - Style.space(90))
            implicitHeight: 0
            clip: true

            Flickable {
              id: appDetailsScroll
              anchors.fill: parent
              visible: !!root.selectedApp
              clip: true
              contentWidth: width
              contentHeight: appDetailsContent.implicitHeight
              boundsBehavior: Flickable.StopAtBounds
              flickableDirection: Flickable.VerticalFlick
              Controls.ScrollBar.vertical: Controls.ScrollBar { policy: Controls.ScrollBar.AsNeeded }

              ColumnLayout {
                id: appDetailsContent
                width: appDetailsScroll.width
                spacing: Style.space(12)
                enabled: !worker.running && !!root.selectedApp
                Ui.PanelSectionHeader { text: "Routing policy"; foreground: Commons.Color.popups.text }
                Label {
                  Layout.fillWidth: true
                  text: "Configured: " + (root.selectedApp?.routing?.configuredMode || "legacy") +
                    " · Effective: " + (root.selectedApp?.routing?.effectiveMode || "unknown") +
                    " · Source: " + (root.selectedApp?.routing?.policySource || "unknown")
                  wrapMode: Text.Wrap
                }
                Label {
                  Layout.fillWidth: true
                  text: root.selectedApp?.routing?.profile
                    ? "Effective app proxy: " + root.isolateBidi(root.connectionListItems.find(p => p.id === root.selectedApp.routing.profile)?.label || "Missing profile")
                    : root.selectedApp?.routing?.systemProfileCandidate
                      ? "Configured TUN candidate (not verified): " + root.isolateBidi(root.connectionListItems.find(p => p.id === root.selectedApp.routing.systemProfileCandidate)?.label || "Unknown")
                      : "No app-level proxy selected"
                  horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                  wrapMode: Text.Wrap
                }
                Label {
                  Layout.fillWidth: true
                  text: root.selectedApp?.routing?.routingReason || ""
                  wrapMode: Text.Wrap
                  opacity: 0.75
                }
                RowLayout {
                  Layout.fillWidth: true
                  Action { text: "Automatic"; selected: root.selectedApp?.routing?.configuredMode === "automatic"; onClicked: root.invoke("app-routing-mode", [app.currentValue, "automatic"]) }
                  Action { text: "Follow System"; selected: root.selectedApp?.routing?.configuredMode === "follow_system"; onClicked: root.invoke("app-routing-mode", [app.currentValue, "follow_system"]) }
                }
                Label { Layout.fillWidth: true; text: "Direct bypass and Network Proxy are not available yet."; wrapMode: Text.Wrap; opacity: 0.65 }
                Ui.PanelSeparator { Layout.fillWidth: true }
                Ui.PanelSectionHeader { text: "Application connectivity"; foreground: Commons.Color.popups.text }
                RowLayout {
                  Layout.fillWidth: true
                  Action {
                    text: appProbeWorker.running && appProbeWorker.appId === root.selectedApp?.id
                      ? "Checking application route…" : "Check application route"
                    enabled: !!root.selectedApp && !appProbeWorker.running && !worker.running && !probeWorker.running
                    selected: false
                    onClicked: root.probeSelectedApplication()
                  }
                  Label {
                    Layout.fillWidth: true
                    text: root.selectedAppProbe
                      ? (root.selectedAppProbe.supported === false ? "Not supported" :
                         root.selectedAppProbe.success ? "Reachable" : "Failed")
                      : "Not checked"
                    color: root.selectedAppProbe?.supported === false ? Commons.Color.popups.text :
                      root.selectedAppProbe?.success ? "#8acb88" : root.selectedAppProbe ? "#ff7777" : Commons.Color.popups.text
                    opacity: root.selectedAppProbe ? 1 : 0.6
                    font.pixelSize: Style.font.caption
                    elide: Text.ElideRight
                  }
                }
                Label {
                  Layout.fillWidth: true
                  visible: !!root.selectedAppProbe
                  text: root.selectedAppProbe
                    ? root.selectedAppProbe.message + (root.selectedAppProbe.transport && root.selectedAppProbe.transport !== "unavailable"
                        ? " · " + root.selectedAppProbe.transport : "") : ""
                  wrapMode: Text.Wrap
                  font.pixelSize: Style.font.caption
                }
                Repeater {
                  model: root.selectedAppProbe?.targets || []
                  delegate: RowLayout {
                    required property var modelData
                    Layout.fillWidth: true
                    Label {
                      Layout.fillWidth: true
                      text: modelData.name
                      font.pixelSize: Style.font.caption
                      elide: Text.ElideRight
                    }
                    Label {
                      text: modelData.success ? "HTTP " + modelData.http_status + " · " + modelData.latency_ms + " ms" : modelData.message
                      color: modelData.success ? "#8acb88" : "#ff7777"
                      font.pixelSize: Style.font.caption
                      elide: Text.ElideRight
                    }
                  }
                }
                Label {
                  Layout.fillWidth: true
                  visible: !!root.selectedAppProbe?.scope
                  text: root.selectedAppProbe?.scope || ""
                  wrapMode: Text.Wrap
                  font.pixelSize: Style.font.caption
                  opacity: 0.6
                }
                Ui.PanelSeparator { Layout.fillWidth: true }
                Ui.PanelSectionHeader { text: "Choose a connection"; foreground: Commons.Color.popups.text }
                Selection { id: profile; model: root.connectionListItems; triggerLabel: currentText || "No connections yet" }
                Label {
                  Layout.fillWidth: true
                  visible: !root.connectionListItems.length
                  text: "Add a connection first to use it with this app."
                  opacity: 0.7
                }
                Action {
                  visible: !root.connectionListItems.length
                  text: "Add a connection"
                  onClicked: { root.activeTab = 1; root.proxyPage = 2 }
                }
                RowLayout {
                  Layout.fillWidth: true
                  spacing: Style.space(8)
                  enabled: root.hasPair
                  Action { selected: true; text: coreAppLaunchProc.running ? "Launching…" : "Launch once"; enabled: !coreAppLaunchProc.running; onClicked: root.pair("once") }
                  Action {
                    text: root.savedCoreLauncherChoice ? "✓ Always use · Core" : (root.savedAppChoice ? "✓ Always use · Saved" : "Always use · App Proxy")
                    enabled: !coreLauncherProc.running
                    background: root.savedAppChoice ? Qt.rgba(0.54, 0.80, 0.53, 0.10) : "transparent"
                    foreground: root.savedAppChoice ? "#8acb88" : Commons.Color.popups.text
                    accent: root.savedAppChoice ? "#8acb88" : Commons.Color.accent
                    onClicked: if (!root.savedAppChoice) root.pair("default")
                  }
                }
                Label {
                  Layout.fillWidth: true
                  text: "Always use explicitly overrides the group. Automatic inherits the group. Close a running app before relaunching."
                  font.pixelSize: Style.font.caption
                  opacity: 0.7
                }
                Action {
                  visible: !!root.selectedCoreLauncher || !!root.selectedApp?.profile || (root.selectedApp?.routing?.configuredMode !== "legacy" && !!root.selectedApp)
                  text: "Clear individual routing policy"
                  iconText: "󰆴"
                  foreground: "#ff7777"
                  accent: "#ff7777"
                  bordered: true
                  enabled: !coreLauncherProc.running && !worker.running
                  onClicked: {
                    if (root.selectedCoreLauncher) root.removeCoreLauncher(app.currentValue)
                    else root.invoke("clear", [app.currentValue])
                  }
                }
                Action {
                  text: root.appAdvanced ? "▾ App settings" : "▸ App settings"
                  bordered: false
                  leftAlign: true
                  onClicked: root.appAdvanced = !root.appAdvanced
                }
                ColumnLayout {
                  Layout.fillWidth: true
                  visible: root.appAdvanced
                  spacing: Style.space(6)
                Ui.Dropdown {
                  Layout.fillWidth: true
                  label: "Application group"
                  options: {
                    if (!root.coreAppsInitialized) return root.groupOptions("apps", false)
                    const opts = [{value: "", label: "Ungrouped"}]
                    for (const gid of Object.keys(root.coreAppGroups)) opts.push({value: gid, label: root.isolateBidi(root.coreAppGroups[gid])})
                    return opts
                  }
                  value: root.selectedApp?.group || ""
                  onChanged: function(group) {
                    const ca = root.coreAppsInitialized ? root.coreAppForId(app.currentValue) : null
                    if (ca) {
                      root.runCoreAppMutation("group-assign", {id: ca.id, revision: ca.revision, group: group || ""}, "Updated app group in Rust Core.", "Could not update app group in Rust Core.")
                      return
                    }
                    root.invoke("group-assign", ["apps", app.currentValue, group])
                  }
                }
                RowLayout {
                  Layout.fillWidth: true
                  Label {
                    Layout.fillWidth: true
                    text: "Runtime: " + (root.selectedApp?.detection?.runtime || "Unknown") +
                      (root.selectedApp?.detection?.confidence && root.selectedApp.detection.confidence !== "unknown" ? " · " + root.selectedApp.detection.confidence + " confidence" : "")
                    font.bold: true
                  }
                  Action {
                    Layout.fillWidth: false
                    iconText: "󰑐"
                    bordered: false
                    tooltipText: "Rescan · " + ((root.selectedApp?.detection?.evidence || []).concat(root.selectedApp?.detection?.warnings || []).join(" · ") || "No reliable runtime signature found")
                    enabled: !worker.running
                    onClicked: root.invoke("list", [])
                  }
                }
                Ui.Dropdown {
                  id: electron
                  Layout.fillWidth: true
                  label: "Compatibility"
                  options: root.launchModes
                  value: "auto"
                  enabled: true
                  onChanged: function(selected) { value = selected }
                }
                Label {
                  Layout.fillWidth: true
                  text: "Automatic chooses Electron compatibility only when the runtime is identified with high confidence. Other apps use standard proxy settings."
                  font.pixelSize: Style.font.caption
                  opacity: 0.65
                }
                }

              }
            }
          }
        }
        ColumnLayout {
          Layout.fillWidth: true
          Layout.fillHeight: true
          visible: !!root.selectedAppGroup
          spacing: Style.space(12)
          Label {
            text: root.effectiveAppGroups[root.selectedAppGroup] || ""
            font.pixelSize: Style.font.subtitle
            font.bold: true
          }
          Label {
            Layout.fillWidth: true
            text: root.effectiveApps.filter(a => a.group === root.selectedAppGroup).length + " apps · one shared connection"
            font.pixelSize: Style.font.caption
            opacity: 0.7
          }
          Ui.PanelSeparator { Layout.fillWidth: true }
          Label {
            Layout.fillWidth: true
            text: root.effectiveAppGroupSettings[root.selectedAppGroup]?.profile
              ? "Saved connection: " + root.isolateBidi(root.connectionListItems.find(p => p.id === root.effectiveAppGroupSettings[root.selectedAppGroup].profile)?.label || "—")
              : "No shared connection assigned"
            horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
            font.bold: true
          }
          Selection { id: groupProxy; model: root.connectionListItems; triggerLabel: currentText || "No connections yet" }
          Action {
            visible: !root.connectionListItems.length
            text: "Add a connection"
            onClicked: { root.activeTab = 1; root.proxyPage = 2 }
          }
          Action {
            selected: false
            background: root.savedGroupChoice ? Qt.rgba(0.54, 0.80, 0.53, 0.10) : "transparent"
            foreground: root.savedGroupChoice ? "#8acb88" : Commons.Color.popups.text
            accent: root.savedGroupChoice ? "#8acb88" : Commons.Color.accent
            text: root.savedGroupChoice ? "✓ Always use · Saved" : "Always use for this group"
            enabled: !worker.running && !coreAppMutProc.running && groupProxy.currentIndex >= 0
            onClicked: {
              if (root.savedGroupChoice) return
              const grp = root.coreAppGroupForId(root.selectedAppGroup)
              const coreMatch = root.selectedCoreMatchForProfile(groupProxy.currentValue)
              if (grp && coreMatch) {
                root.runCoreAppMutation(
                  "set-group-rule",
                  {id: grp.id, revision: grp.revision, profileId: coreMatch.id, profileRevision: coreMatch.revision, compatibility: groupElectron.value},
                  "Saved shared connection for group in Rust Core.",
                  "Could not save shared connection in Rust Core."
                )
                return
              }
              root.invoke("group-default", [root.selectedAppGroup, groupProxy.currentValue, groupElectron.value])
            }
          }
          Action {
            visible: !!root.effectiveAppGroupSettings[root.selectedAppGroup]?.profile
            text: "Remove shared connection"
            foreground: "#ff7777"
            accent: "#ff7777"
            bordered: false
            enabled: !worker.running && !coreAppMutProc.running
            onClicked: {
              const grp = root.coreAppGroupForId(root.selectedAppGroup)
              if (grp) {
                root.runCoreAppMutation(
                  "clear-group-rule",
                  {id: grp.id, revision: grp.revision},
                  "Cleared shared connection for group in Rust Core.",
                  "Could not clear shared connection in Rust Core."
                )
                return
              }
              root.invoke("group-clear", [root.selectedAppGroup])
            }
          }
          Label {
            Layout.fillWidth: true
            text: "Applies on the next launch of each member. Removing the shared connection restores individual settings."
            font.pixelSize: Style.font.caption
            opacity: 0.7
          }
          Action {
            text: root.groupAdvanced ? "▾ Group settings" : "▸ Group settings"
            leftAlign: true
            bordered: false
            onClicked: root.groupAdvanced = !root.groupAdvanced
          }
          Ui.Dropdown {
            id: groupElectron
            Layout.fillWidth: true
            visible: root.groupAdvanced
            label: "Compatibility"
            options: root.launchModes
            value: "auto"
            onChanged: function(selected) { value = selected }
          }
          Item { Layout.fillHeight: true }
          Label { text: "Drag applications onto a group to move them."; font.pixelSize: Style.font.caption; opacity: 0.65 }
        }
      }
      RowLayout {
        Layout.fillWidth: true
        Layout.preferredHeight: Style.space(490)
        spacing: Style.space(20)
        visible: root.activeTab === 1

        ColumnLayout {
          Layout.preferredWidth: Style.space(265)
          Layout.maximumWidth: Style.space(265)
          Layout.minimumWidth: Style.space(265)
          Layout.fillHeight: true
          spacing: Style.space(10)
          Ui.PanelSectionHeader { text: "Your connections"; foreground: Commons.Color.popups.text }
          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(6)
            Field { id: proxySearch; placeholderText: "Find connections…" }
            Action {
              Layout.fillWidth: false
              iconText: "󰐕"
              tooltipText: "Add connection"
              bordered: false
              horizontalPadding: Style.space(6)
              onClicked: { root.proxyPage = 2; root.importMethod = "link" }
            }
            Action {
              Layout.fillWidth: false
              iconText: "󰉗"
              tooltipText: "Create group"
              bordered: false
              horizontalPadding: Style.space(6)
              selected: root.manageProxyGroups
              enabled: !worker.running
              onClicked: {
                root.manageProxyGroups = !root.manageProxyGroups
                if (root.manageProxyGroups) proxyGroupName.forceActiveFocus()
              }
            }
          }
          ColumnLayout {
            Layout.fillWidth: true
            visible: root.manageProxyGroups
            spacing: Style.space(6)
            Field { id: proxyGroupName; placeholderText: "New group name" }
            RowLayout {
              Layout.fillWidth: true
              Action {
                text: "Create group"
                enabled: !worker.running && !coreGroupMutProc.running && proxyGroupName.text.trim().length > 0
                onClicked: {
                  const label = proxyGroupName.text.trim()
                  if (!label) return
                  root.runCoreGroupAction(
                    "create",
                    {label: label},
                    "Created group \"" + label + "\" in Rust Core.",
                    "Could not create group in Rust Core."
                  )
                  proxyGroupName.clear()
                }
              }
            }
          }

          GroupTree {
            enabled: !worker.running && !coreDeleteProc.running && !coreGroupMutProc.running && !coreRenameProc.running
            deletionEnabled: !worker.running && !coreDeleteProc.running && !coreGroupMutProc.running && !coreRenameProc.running && !probeWorker.running
            onDeleteRequested: function(kind, id, anchor) { root.requestListDeletion("profiles", kind, id, anchor) }
            onRenameRequested: function(kind, id, name) {
              deletionPopover.close()
              if (kind === "group") {
                if (String(id).startsWith("__core_grp:")) {
                  const coreGrp = root.coreGroups.find(g => ("__core_grp:" + g.id) === id)
                  if (coreGrp) {
                    root.runCoreGroupAction(
                      "rename",
                      {id: coreGrp.id, revision: coreGrp.revision, label: name},
                      "Renamed group to \"" + name + "\" in Rust Core.",
                      "Could not rename group in Rust Core."
                    )
                  }
                  return
                }
                root.invoke("group-rename", ["profiles", id, name])
              } else {
                const coreItem = root.coreOnlyProfiles.find(item => item.id === id)
                if (coreItem) {
                  root.renameCoreProfile(coreItem, name)
                  return
                }
                root.invoke("rename-proxy", [id, name])
              }
            }
            Layout.fillWidth: true
            Layout.fillHeight: true
            items: root.connectionListItems
            groups: root.connectionListGroups
            collection: "profiles"
            lastProbes: root.lastProbes
            checkingId: coreProbeProc.running ? coreProbeProc.targetId : (probeWorker.running ? probeWorker.profileId : "")
            search: proxySearch.text
            selectedItem: root.selectedProxyGroup ? "" : root.selectedProxyId
            selectedGroup: root.selectedProxyGroup || "__none"
            onItemSelected: function(id) { root.selectedProxyGroup = ""; root.selectedProxyId = id; root.proxyPage = 0 }
            onGroupSelected: function(id) { root.selectedProxyGroup = id; root.proxyPage = 0; root.monitoring = false; root.configText = "" }
            onMoveRequested: function(id, group) {
              const coreItem = root.coreOnlyProfiles.find(item => item.id === id)
              if (coreItem) {
                const targetCoreGroupId = root.coreGroupIdForListGroup(group)
                if (targetCoreGroupId === null) {
                  root.status = "That group does not exist in Rust Core yet."
                  return
                }
                root.assignCoreProfileToGroup(coreItem, targetCoreGroupId)
              } else {
                root.invoke("group-assign", ["profiles", id, group])
              }
            }
          }
        }
        Rectangle {
          Layout.fillHeight: true
          implicitWidth: 1
          color: Commons.Color.popups.text
          opacity: 0.12
        }
        ColumnLayout {
          Layout.fillWidth: true
          Layout.fillHeight: true
          spacing: Style.space(10)
          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(6)
            Label {
              Layout.fillWidth: true
              text: root.proxyPage === 2 ? "Add connection" : root.selectedProxyGroup
                ? root.isolateBidi(root.groups.profiles?.[root.selectedProxyGroup] || root.connectionListGroups[root.selectedProxyGroup] || "")
                : (root.selectedProxy?.label ? root.isolateBidi(root.selectedProxy.label)
                  : (root.selectedCoreProfile?.label ? root.isolateBidi(root.selectedCoreProfile.label) : "Select a proxy"))
              horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
              font.pixelSize: Style.font.subtitle
              font.bold: true
              elide: Text.ElideRight
              wrapMode: Text.NoWrap
            }
            Action {
              Layout.fillWidth: false
              visible: root.proxyPage === 2
              text: "Back"
              bordered: false
              onClicked: root.proxyPage = 0
            }
          }
          RowLayout {
            Layout.fillWidth: true
            visible: root.proxyPage !== 2 && !root.selectedProxyGroup && !!root.selectedProxy
            spacing: Style.space(6)
            Action {
              text: "Overview"
              selected: root.proxyPage === 0
              enabled: !!root.selectedProxy
              onClicked: { root.proxyPage = 0; root.configText = "" }
            }
            Action {
              text: "Details"
              selected: root.proxyPage === 1
              enabled: !!root.selectedProxy
              onClicked: root.proxyPage = 1
            }
          }
          Ui.PanelSeparator { Layout.fillWidth: true }

          ColumnLayout {
            id: coreProfileCard
            visible: root.proxyPage !== 2 && !root.selectedProxyGroup && !root.selectedProxy && !!root.selectedCoreProfile
            Layout.fillWidth: true
            spacing: Style.space(10)
            Rectangle {
              Layout.fillWidth: true
              implicitHeight: coreProfileBody.implicitHeight + Style.space(20)
              radius: Style.cornerRadius
              color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.05)
              border.color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.14)
              ColumnLayout {
                id: coreProfileBody
                anchors.fill: parent
                anchors.margins: Style.space(10)
                spacing: Style.space(6)
                Label {
                  Layout.fillWidth: true
                  text: root.selectedCoreProfile
                    ? String(root.selectedCoreProfile.protocol || "").toUpperCase() + " · Saved in Rust Core"
                    : ""
                  font.bold: true
                }
                Label {
                  Layout.fillWidth: true
                  text: root.selectedCoreProfile?.has_credential
                    ? "Encrypted login stored securely."
                    : "No login saved."
                  font.pixelSize: Style.font.caption
                  color: Commons.Color.accent
                }
                Label {
                  Layout.fillWidth: true
                  text: coreProbeProc.running && coreProbeProc.targetId === root.selectedCoreProfile?.id
                    ? "Checking connection…"
                    : root.selectedCoreProfile && root.lastProbes[root.selectedCoreProfile.id]
                      ? (root.lastProbes[root.selectedCoreProfile.id].success
                        ? "Connection works · " + root.lastProbes[root.selectedCoreProfile.id].latency_ms + " ms"
                        : "Connection failed · " + (root.lastProbes[root.selectedCoreProfile.id].message || "error"))
                      : "Not tested yet. Click Test connection to check if it works."
                  font.pixelSize: Style.font.caption
                  color: root.selectedCoreProfile && root.lastProbes[root.selectedCoreProfile.id]
                    ? (root.lastProbes[root.selectedCoreProfile.id].success ? "#8acb88" : "#ff7777")
                    : Commons.Color.popups.text
                  opacity: root.selectedCoreProfile && root.lastProbes[root.selectedCoreProfile.id] ? 1 : 0.72
                  wrapMode: Text.Wrap
                }
                Label {
                  Layout.fillWidth: true
                  text: root.selectedCoreProfile && root.engineRuntime.connections[root.selectedCoreProfile.id]?.running
                    ? "Active in Rust Core."
                    : "Starts automatically when needed."
                  font.pixelSize: Style.font.caption
                  opacity: root.selectedCoreProfile && root.engineRuntime.connections[root.selectedCoreProfile.id]?.running ? 0.95 : 0.65
                }
                Action {
                  text: root.coreProfileDetailsExpanded ? "▾ Technical details" : "▸ Technical details"
                  bordered: false
                  leftAlign: true
                  onClicked: root.coreProfileDetailsExpanded = !root.coreProfileDetailsExpanded
                }
                Label {
                  Layout.fillWidth: true
                  visible: root.coreProfileDetailsExpanded
                  text: root.selectedCoreProfile
                    ? "Engine: " + root.selectedCoreProfile.engine + " · Transport: " + root.selectedCoreProfile.transport
                      + " · Security: " + root.selectedCoreProfile.security + " · ID: " + root.selectedCoreProfile.id.slice(0, 8)
                      + " (rev " + root.selectedCoreProfile.revision + ")"
                    : ""
                  font.pixelSize: Style.font.caption
                  opacity: 0.7
                  wrapMode: Text.Wrap
                }
              }
            }
            RowLayout {
              Layout.fillWidth: true
              spacing: Style.space(6)
              Field {
                id: coreRenameField
                placeholderText: root.selectedCoreProfile?.label || "Connection name"
                enabled: !coreRenameProc.running && !coreDeleteProc.running && !!root.selectedCoreProfile
              }
              Action {
                Layout.fillWidth: false
                text: coreRenameProc.running ? "Saving…" : "Rename"
                enabled: !coreRenameProc.running && !coreDeleteProc.running && !coreGroupMutProc.running
                  && !!root.selectedCoreProfile && coreRenameField.text.trim().length > 0
                onClicked: {
                  if (root.selectedCoreProfile) {
                    root.renameCoreProfile(root.selectedCoreProfile, coreRenameField.text)
                    coreRenameField.clear()
                  }
                }
              }
            }
            Ui.Dropdown {
              Layout.fillWidth: true
              label: "Group"
              options: root.coreProfileGroupOptions
              value: root.selectedCoreProfile?.coreGroupId || ""
              enabled: !coreGroupMutProc.running && !coreDeleteProc.running && !coreRenameProc.running && !!root.selectedCoreProfile && root.coreGroups.length > 0
              onChanged: function(groupId) {
                if (root.selectedCoreProfile && groupId !== (root.selectedCoreProfile.coreGroupId || "")) {
                  root.assignCoreProfileToGroup(root.selectedCoreProfile, groupId)
                }
              }
            }
            RowLayout {
              Layout.fillWidth: true
              spacing: Style.space(8)
              Action {
                Layout.fillWidth: false
                selected: true
                text: coreProbeProc.running && coreProbeProc.targetId === root.selectedCoreProfile?.id
                  ? "Checking…" : "Test connection"
                enabled: !coreProbeProc.running && !coreDeleteProc.running && !coreGroupMutProc.running && !!root.selectedCoreProfile
                onClicked: if (root.selectedCoreProfile) root.probeCoreProfile(root.selectedCoreProfile)
              }
              Action {
                id: coreDeleteBtn
                Layout.fillWidth: false
                text: "Delete from Core"
                enabled: !coreDeleteProc.running && !coreProbeProc.running && !coreGroupMutProc.running && !!root.selectedCoreProfile
                onClicked: if (root.selectedCoreProfile)
                  root.requestListDeletion("profiles", "item", root.selectedCoreProfile.id, coreDeleteBtn)
              }
            }
            Item { Layout.fillHeight: true }
          }

          ColumnLayout {
            visible: root.proxyPage === 0 && !root.selectedProxyGroup && !!root.selectedProxy
            Layout.fillWidth: true
            spacing: Style.space(10)
            RowLayout {
              Layout.fillWidth: true
              Rectangle {
                implicitWidth: Style.space(8)
                implicitHeight: width
                radius: width / 2
                color: root.lastSample?.success ? Commons.Color.accent : Commons.Color.popups.text
                opacity: root.lastSample ? 1 : 0.3
              }
              Label {
                Layout.fillWidth: true
                text: probeWorker.running && probeWorker.profileId === root.selectedProxyId ? "Checking connection…" :
                  root.lastSample ? (root.lastSample.success ? "Connection works" : "Connection check failed") : "Not checked yet"
              }
              Label {
                text: root.lastSample?.success ? root.lastSample.latency_ms + " ms" : "—"
                font.bold: true
                color: Commons.Color.accent
              }
            }
            RowLayout {
              Layout.fillWidth: true
              Ui.Toggle {
                Layout.fillWidth: true
                label: "Keep checking"
                description: "While this tab is open"
                foreground: Commons.Color.popups.text
                checked: root.monitoring
                enabled: !!root.selectedProxy
                onClicked: {
                  root.monitoring = !root.monitoring
                  if (root.monitoring) root.probe()
                }
              }
              Action {
                Layout.fillWidth: false
                text: "Test connection"
                enabled: !!root.selectedProxy && !probeWorker.running && !coreProbeProc.running && !worker.running
                onClicked: root.probe()
              }
            }
            Label {
              Layout.fillWidth: true
              text: !root.engineRuntime.known ? "Engine status unknown" : root.engineRuntime.connections[root.selectedProxyId]?.running ? "Connection engine running" : "Engine starts automatically when needed"
              font.pixelSize: Style.font.caption
              opacity: 0.7
            }
            Label {
              Layout.fillWidth: true
              visible: !!root.lastSample
              text: root.lastSample ? root.lastSample.message + " · " + Qt.formatDateTime(new Date(root.lastSample.checked_at * 1000), "yyyy-MM-dd HH:mm:ss") : ""
              font.pixelSize: Style.font.caption
              opacity: 0.75
            }
            Action {
              text: root.connectionAdvanced ? "▾ Test details" : "▸ Test details"
              bordered: false
              leftAlign: true
              onClicked: root.connectionAdvanced = !root.connectionAdvanced
            }
            ColumnLayout {
              Layout.fillWidth: true
              visible: root.connectionAdvanced
              spacing: Style.space(6)
            RowLayout {
              Layout.fillWidth: true
              Ui.PanelSectionHeader { text: "Latency histogram"; foreground: Commons.Color.popups.text; Layout.fillWidth: true }
              Label { text: root.samples.length + " / 30 checks"; font.pixelSize: Style.font.caption; opacity: 0.6 }
            }
            RowLayout {
              Layout.fillWidth: true
              Layout.preferredHeight: Style.space(112)
              spacing: Style.space(8)
              Repeater {
                model: ["<100", "100–300", "300–600", "600–1k", "≥1k"]
                ColumnLayout {
                  required property int index
                  required property string modelData
                  Layout.fillWidth: true
                  Layout.fillHeight: true
                  spacing: Style.space(4)
                  Item {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Rectangle {
                      anchors.bottom: parent.bottom
                      width: parent.width
                      height: Math.max(1, parent.height * root.latencyBins[index] / Math.max(1, ...root.latencyBins))
                      color: Commons.Color.accent
                      opacity: root.latencyBins[index] ? 0.7 : 0.12
                      radius: Style.cornerRadius
                    }
                    Label {
                      anchors.horizontalCenter: parent.horizontalCenter
                      anchors.top: parent.top
                      text: root.latencyBins[index] || ""
                      font.pixelSize: Style.font.caption
                    }
                  }
                  Label {
                    Layout.alignment: Qt.AlignHCenter
                    text: modelData
                    font.pixelSize: Style.font.caption
                    opacity: 0.65
                  }
                }
              }
            }
            Label {
              Layout.fillWidth: true
              text: "HTTPS response time in ms · " + root.samples.filter(sample => !sample.success).length + " failed"
              font.pixelSize: Style.font.caption
              opacity: 0.6
            }
            Ui.PanelSeparator { Layout.fillWidth: true }
            GridLayout {
              columns: 2
              Layout.fillWidth: true
              columnSpacing: Style.space(20)
              rowSpacing: Style.space(6)
              Label { text: "Protocol"; opacity: 0.6; font.pixelSize: Style.font.caption }
              Label { text: root.selectedProxy?.protocol?.toUpperCase() || "—"; Layout.fillWidth: true }
              Label { text: "Endpoint"; opacity: 0.6; font.pixelSize: Style.font.caption }
              Label {
                text: root.selectedProxy ? root.selectedProxy.server + ":" + root.selectedProxy.port : "—"
                Layout.fillWidth: true
                elide: Text.ElideMiddle
                wrapMode: Text.NoWrap
              }
              Label { text: "Transport / security"; opacity: 0.6; font.pixelSize: Style.font.caption }
              Label { text: root.selectedProxy ? root.selectedProxy.transport + " · " + root.selectedProxy.security : "—" }
            }
            Label {
              Layout.fillWidth: true
              text: (root.lastSample ? "Last check " + Qt.formatDateTime(new Date(root.lastSample.checked_at * 1000), "HH:mm:ss") + " · " : "") +
                "HTTPS check via www.gstatic.com."
              font.pixelSize: Style.font.caption
              opacity: 0.6
            }
            }
          }
          ColumnLayout {
            Layout.fillWidth: true
            visible: root.proxyPage === 0 && !root.selectedProxyGroup && !root.selectedProxy && !root.selectedCoreProfile
            Label { Layout.fillWidth: true; text: "Add your first connection to get started."; opacity: 0.7 }
            Action { text: "Add connection"; onClicked: { root.proxyPage = 2; root.importMethod = "link" } }
          }

          ColumnLayout {
            visible: root.proxyPage === 1 && !root.selectedProxyGroup
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: Style.space(10)
            RowLayout {
              Layout.fillWidth: true
              Field { id: renameField; placeholderText: "Profile name" }
              Action {
                Layout.fillWidth: false
                text: "Rename"
                enabled: !!root.selectedProxy && !worker.running && renameField.length > 0
                onClicked: root.invoke("rename-proxy", [root.selectedProxyId, renameField.text])
              }
            }
            Ui.Dropdown {
              Layout.fillWidth: true
              label: "Proxy group"
              options: root.groupOptions("profiles", false)
              value: root.selectedProxy?.group || ""
              enabled: !!root.selectedProxy && !worker.running
              onChanged: function(group) { root.invoke("group-assign", ["profiles", root.selectedProxyId, group]) }
            }
            Label {
              Layout.fillWidth: true
              text: "The configuration may contain passwords and private keys."
              font.pixelSize: Style.font.caption
              opacity: 0.65
            }
            Action {
              text: root.configText ? "Hide configuration" : "Show configuration"
              enabled: !!root.selectedProxy && !worker.running
              onClicked: {
                if (root.configText) root.configText = ""
                else root.invoke("get-config", [root.selectedProxyId])
              }
            }
            Controls.ScrollView {
              Layout.fillWidth: true
              Layout.fillHeight: true
              clip: true
              visible: root.configText !== ""
              contentWidth: availableWidth
              Controls.TextArea {
                text: root.configText
                readOnly: true
                textFormat: TextEdit.PlainText
                wrapMode: TextEdit.WrapAnywhere
                color: Commons.Color.popups.text
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                background: Rectangle { color: "transparent" }
              }
            }
            Item { Layout.fillHeight: true; visible: root.configText === "" }
          }

          ColumnLayout {
            visible: !!root.selectedProxyGroup && root.proxyPage !== 2
            Layout.fillWidth: true
            spacing: Style.space(12)
            Label {
              Layout.fillWidth: true
              text: "Drag proxies onto this group to organize them."
              opacity: 0.7
            }
            Label {
              Layout.fillWidth: true
              visible: !!root.selectedProxyGroup
              text: (root.connectionListItems.filter(p => p.group === root.selectedProxyGroup).length) + " connections"
            }
            Action {
              text: "Refresh subscription"
              visible: !!root.subscriptions[root.selectedProxyGroup]
              enabled: !worker.running
              onClicked: root.invoke("refresh-subscription", [root.selectedProxyGroup])
            }
            Label {
              visible: !!root.subscriptions[root.selectedProxyGroup]
              text: "Subscription group"
              font.pixelSize: Style.font.caption
              opacity: 0.65
            }
          }

          Controls.ScrollView {
            visible: root.proxyPage === 2
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            clip: true
            enabled: !worker.running
            ColumnLayout {
              width: parent.width
            spacing: Style.space(10)
            Label {
              Layout.fillWidth: true
              text: "Choose how you received your connection."
              opacity: 0.7
            }
            Ui.Dropdown {
              Layout.fillWidth: true
              label: "Add from"
              value: root.importMethod
              options: [{value: "manual", label: strings.t("manualConnection.methodOption")},
                        {value: "link", label: "Connection link"}, {value: "subscription", label: "Subscription link"},
                        {value: "clipboard", label: "Clipboard"}, {value: "file", label: "File"},
                        {value: "existing", label: "Another app (Throne / v2rayN)"}]
              onChanged: function(selected) { root.importMethod = selected; root.clearLinkImport() }
            }
            ColumnLayout {
              Layout.fillWidth: true
              visible: root.importMethod === "manual"
              NativeViews.ManualConnection {
                Layout.fillWidth: true
                bridge: nativeManualConnection
                profileBridge: nativeManualProfiles
                collapsible: false
                expanded: true
              }
            }
            ColumnLayout {
              Layout.fillWidth: true
              visible: root.importMethod === "link"
              Field { id: profileName; placeholderText: "Name (optional)" }
              Field { id: uri; password: true; placeholderText: "Paste connection link" }
              Action {
                selected: true
                text: coreLinkImportProc.running ? "Checking link…" : "Review link"
                enabled: uri.length > 0 && !coreLinkImportProc.running
                onClicked: {
                  const raw = uri.text
                  const name = profileName.text
                  uri.clear()
                  root.previewCoreLinks(raw, "", name)
                }
              }
            }
            ColumnLayout {
              Layout.fillWidth: true
              visible: root.importMethod === "subscription"
              NativeViews.SubscriptionImport {
                Layout.fillWidth:true
                bridge:nativeSubscriptionImport
                profileBridge:nativeImportProfiles
                expanded:true
              }
              Ui.PanelSeparator {Layout.fillWidth:true}
              Label {
                Layout.fillWidth:true
                text:strings.t("subscriptionImport.legacyNotice")
                font.pixelSize:Style.font.caption
                opacity:0.72
                wrapMode:Text.Wrap
              }
              Action {
                Layout.fillWidth:true
                text:root.legacySubscriptionOpen?strings.t("subscriptionImport.hideLegacy"):strings.t("subscriptionImport.showLegacy")
                onClicked:root.legacySubscriptionOpen=!root.legacySubscriptionOpen
              }
              ColumnLayout {
                Layout.fillWidth:true
                visible:root.legacySubscriptionOpen
                Field {id:subscriptionName;placeholderText:strings.t("subscriptionImport.legacyGroup")}
                Field {id:subscriptionUrl;placeholderText:strings.t("subscriptionImport.legacyUrl");password:true}
                Action {
                  selected:true
                  text:strings.t("subscriptionImport.legacyApply")
                  enabled:subscriptionUrl.length>0&&!worker.running
                  onClicked:{root.invoke("subscription",[subscriptionName.text],subscriptionUrl.text);subscriptionUrl.clear()}
                }
              }
            }
            Action {
              visible: root.importMethod === "clipboard"
              selected: true
              text: coreLinkImportProc.running ? "Checking clipboard…" : "Import from clipboard"
              enabled: !coreLinkImportProc.running
              onClicked: root.importLinksFromClipboard()
            }
            ColumnLayout {
              Layout.fillWidth: true
              visible: root.importMethod === "existing"
              Action { text: strings.t("throne"); enabled: !coreLinkImportProc.running; onClicked: root.previewCoreClient("throne", "") }
              Action { text: strings.t("v2rayn"); enabled: !coreLinkImportProc.running; onClicked: root.previewCoreClient("v2rayn", "") }
              Label { Layout.fillWidth: true; text: "Import saved connections from another installed app."; font.pixelSize: Style.font.caption; opacity: 0.65 }
            }
            ColumnLayout {
              Layout.fillWidth: true
              visible: root.importMethod === "file"
              RowLayout {
                Layout.fillWidth: true
                Field { id: importPath; placeholderText: "File path" }
                Action { Layout.fillWidth: false; text: "Browse…"; onClicked: root.openFilePicker("proxy-import") }
              }
              Action {
                selected: true
                text: coreLinkImportProc.running ? "Reading file…" : "Review file"
                enabled: importPath.text.trim().length > 0 && !coreLinkImportProc.running
                onClicked: root.previewCoreLinks("", importPath.text.trim(), "")
              }
            }
            Label {
              Layout.fillWidth: true
              visible: root.linkImportError !== ""
              text: root.linkImportError
              color: "#ff7777"
              font.pixelSize: Style.font.caption
              wrapMode: Text.Wrap
            }
            Rectangle {
              Layout.fillWidth: true
              visible: !!root.linkImportPreview
              implicitHeight: linkReviewCol.implicitHeight + Style.space(16)
              radius: Style.cornerRadius
              color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.05)
              border.color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.16)
              ColumnLayout {
                id: linkReviewCol
                anchors.fill: parent
                anchors.margins: Style.space(8)
                spacing: Style.space(6)
                Label {
                  Layout.fillWidth: true
                  font.bold: true
                  text: {
                    if (!root.linkImportPreview) return ""
                    const added = root.linkImportPreview.rows.filter(r => r.state === "added").length
                    const dup = root.linkImportPreview.rows.length - added
                    return added + (added === 1 ? " connection ready to save" : " connections ready to save")
                      + (dup > 0 ? " (" + dup + " duplicate skipped)" : "")
                  }
                  wrapMode: Text.Wrap
                }
                Repeater {
                  model: root.linkImportPreview ? root.linkImportPreview.rows.slice(0, 6) : []
                  delegate: Label {
                    required property var modelData
                    Layout.fillWidth: true
                    font.pixelSize: Style.font.caption
                    opacity: modelData.state === "added" ? 0.9 : 0.5
                    text: root.isolateBidi(modelData.label) + " · " + String(modelData.protocol).toUpperCase()
                      + " (" + modelData.host + ":" + modelData.port + ")"
                      + (modelData.state === "repeated" ? " · duplicate" : "")
                    elide: Text.ElideRight
                  }
                }
                Label {
                  Layout.fillWidth: true
                  visible: !!root.linkImportPreview && root.linkImportPreview.rows.length > 6
                  font.pixelSize: Style.font.caption
                  opacity: 0.65
                  text: root.linkImportPreview ? ("… and " + (root.linkImportPreview.rows.length - 6) + " more") : ""
                }
                RowLayout {
                  Layout.fillWidth: true
                  spacing: Style.space(6)
                  Action {
                    selected: true
                    text: coreLinkImportProc.running ? "Saving…" : "Save to Core"
                    enabled: !coreLinkImportProc.running && !!root.linkImportPreview
                      && root.linkImportPreview.rows.some(r => r.state === "added")
                    onClicked: root.applyCoreLinks()
                  }
                  Action {
                    text: "Cancel"
                    enabled: !coreLinkImportProc.running
                    onClicked: root.clearLinkImport()
                  }
                }
              }
            }
          }
          }
          Item { Layout.fillHeight: true; visible: root.proxyPage !== 1 && root.proxyPage !== 2 }
        }
      }
      Controls.ScrollView {
        Layout.fillWidth: true
        Layout.preferredHeight: Style.space(root.deviceAdvanced ? 620 : 470)
        visible: root.activeTab === 2
        contentWidth: availableWidth
        clip: true
        ColumnLayout {
          width: parent.width
          spacing: Style.space(12)
          Device.ModePicker {
            Layout.fillWidth:true
            mode:root.deviceMode
            locked:root.deviceModeLocked
            onModeRequested:function(mode){root.deviceMode=mode;root.deviceError=""}
          }
          GridLayout {
            Layout.fillWidth:true
            columns:width>=600?2:1
            columnSpacing:16
            rowSpacing:12
              Device.StatusCard {
                Layout.preferredWidth: 300
                Layout.minimumWidth: 0
                Layout.alignment: Qt.AlignTop
                status:root.deviceStatus
                mode:root.deviceMode
                busy:root.deviceBusy
                operation:root.connectAfterSave || worker.running ? root.operation : ""
                error:root.deviceError || (root.deviceMode==="desktop"?root.effectiveDesktopProxy.error:"")
                canConnect:!root.deviceHint && root.deviceStatus.known===true
                connectHint:root.deviceHint
                onConnectRequested:root.saveDeviceConnection(true)
                onDisconnectRequested:{
                  if (root.deviceMode === "tun") root.invoke("tun-off", [])
                  else if (root.coreDesktopProxy.managed) root.coreDesktopProxyAction("off", null)
                  else root.invoke("desktop-off", [])
                }
                onSetupRequested:root.invoke("tun-setup", [])
                onRefreshRequested:{root.deviceError="";root.refreshCoreDesktopProxyStatus();root.refreshCoreProfiles();root.invoke("list", [])}
              }
            Rectangle {
              Layout.fillWidth:true
              Layout.preferredWidth:480
              Layout.minimumWidth:0
              Layout.alignment:Qt.AlignTop
              implicitHeight:deviceControls.implicitHeight+28
              radius:12
              color:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.035)
              border.color:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.12)
              ColumnLayout {
                id:deviceControls
                anchors.fill:parent
                anchors.margins:14
                spacing:10
                  Label {text:"Connection";font.bold:true;font.pixelSize:Style.font.subtitle}
                  RowLayout {
                    Layout.fillWidth:true
                    Action {text:"Manual";selected:!root.deviceAuto;enabled:!root.deviceBusy;onClicked:root.deviceAuto=false}
                    Action {text:"Auto · fastest";selected:root.deviceAuto;enabled:!root.deviceBusy;onClicked:root.deviceAuto=true}
                  }
                  Ui.Dropdown {
                    Layout.fillWidth:true
                    label:"Group"
                    value:root.deviceGroup
                    options:[{value:"",label:"All connections"}].concat(Object.keys(root.deviceMode === "desktop" ? root.connectionListGroups : (root.groups.profiles || {})).map(id=>({value:id,label:(root.deviceMode === "desktop" ? root.connectionListGroups : root.groups.profiles)[id]})))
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
                    text:root.deviceBest ? "Best recent result: "+root.isolateBidi(root.deviceBest.label) : "No fresh successful result. Probe a connection below."
                    horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                    color:root.deviceBest?Commons.Color.accent:Commons.Color.popups.text
                    font.pixelSize:Style.font.caption
                  }
                  RowLayout {
                    Layout.fillWidth:true
                    Label {
                      Layout.fillWidth:true
                      text:root.deviceSample ? (root.deviceSample.success ? root.deviceSample.latency_ms+" ms" : "Probe failed")+" · "+Qt.formatDateTime(new Date(root.deviceSample.checked_at*1000),"HH:mm:ss") : "Not tested"
                      color:root.deviceSample ? (root.deviceSample.success ? "#8bd5b5" : "#f4a6a6") : Commons.Color.popups.text
                      font.pixelSize:Style.font.caption
                      opacity:0.8
                    }
                    Action {Layout.fillWidth:false;text:(probeWorker.running||coreProbeProc.running)?"Testing…":"Test connection";enabled:!root.deviceBusy&&systemProxy.currentIndex>=0;onClicked:root.probeDevice()}
                  }
                  Label {Layout.fillWidth:true;visible:root.deviceAuto;text:"Auto uses successful probes from the last 5 minutes.";font.pixelSize:Style.font.caption;opacity:0.7}
                  Ui.PanelSeparator { Layout.fillWidth: true }
                  Ui.Dropdown {
                    id:routingMode
                    Layout.fillWidth:true
                    visible:root.deviceMode==="tun"
                    label:"Route traffic"
                    options:[{value:"global",label:"All internet traffic"},{value:"include",label:"Selected destinations only"}]
                    value:"global"
                    enabled:!root.deviceBusy
                    onChanged:function(selected){value=selected}
                  }
                  Label {
                    Layout.fillWidth:true
                    visible:root.deviceMode==="tun"
                    text:routingMode.value==="global"?"Private networks and configured exclusions bypass the proxy.":"Only destinations in the Include list use the proxy. Add them in Advanced."
                    font.pixelSize:Style.font.caption;opacity:0.75
                  }
                  Action {
                    visible:root.deviceMode==="tun"&&root.tunStatus.active
                    text:"Apply changes"
                    enabled:!root.deviceBusy&&!root.deviceHint
                    onClicked:root.saveDeviceConnection(true)
                  }
              }
            }
          }
          Action {
            visible:root.deviceMode==="tun"
            text:root.deviceAdvanced?"▾ Advanced settings":"▸ Advanced settings"
            leftAlign:true
            onClicked:root.deviceAdvanced=!root.deviceAdvanced
          }
          Label {
            Layout.fillWidth: true
            visible: !!root.coreWholeDeviceStatus
            text: root.coreWholeDeviceStatus
              ? ("Rust Core policy: " + (root.coreWholeDeviceStatus.enabled ? "saved" : "off")
                + " (local network bypass " + (root.coreWholeDeviceStatus.lan_bypass ? "on" : "off")
                + ", DNS: " + (root.coreWholeDeviceStatus.dns_mode === "provider_only" ? "proxy only" : root.coreWholeDeviceStatus.dns_mode)
                + ") · live routing uses current mode.")
              : ""
            font.pixelSize: Style.font.caption
            opacity: 0.65
            wrapMode: Text.Wrap
          }
          ColumnLayout {
            Layout.fillWidth:true
            visible:root.deviceMode==="tun"&&root.deviceAdvanced
            enabled:!root.deviceBusy
            spacing:Style.space(8)
            Action {
              visible:root.tunStatus.installed
              text:"Update TUN support"
              onClicked:root.invoke("tun-setup", [])
            }
            Label {Layout.fillWidth:true;text:"Local networks bypass the proxy by default. Include rules override exclusions.";font.pixelSize:Style.font.caption;opacity:0.7}
          Ui.Toggle {
            id: bypassIran
            Layout.fillWidth: true
            label: "Bypass Iranian websites and IPs"
            description: "Chocolate4U lists used by v2rayN, plus .ir domains"
            foreground: Commons.Color.popups.text
            onClicked: checked = !checked
          }
          RowLayout {
            Layout.fillWidth: true
            Action {
              text: "Update Iran lists"
              enabled: !worker.running
              onClicked: root.invoke("iran-update", [])
            }
            Label {
              Layout.fillWidth: true
              text: root.tunStatus.rulesUpdated
                ? "Updated " + Qt.formatDateTime(new Date(root.tunStatus.rulesUpdated * 1000), "yyyy-MM-dd HH:mm")
                : "Lists have not been downloaded"
              font.pixelSize: Style.font.caption
              opacity: 0.65
            }
          }
          Ui.PanelSeparator { Layout.fillWidth: true }
          Label {
            Layout.fillWidth: true
            text: "One domain, URL, IP or CIDR per line. URLs apply to the whole domain. Include rules take priority over Exclude and Iran bypass."
            font.pixelSize: Style.font.caption
            opacity: 0.7
          }
          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(12)
            ColumnLayout {
              Layout.fillWidth: true
              Label { text: "Include · use proxy"; font.pixelSize: Style.font.caption }
              Controls.ScrollView {
                Layout.fillWidth: true
                Layout.preferredHeight: Style.space(115)
                contentWidth: availableWidth
                clip: true
                Editor { id: includeEditor; placeholderText: "example.com\nhttps://example.org\n192.0.2.0/24" }
              }
            }
            ColumnLayout {
              Layout.fillWidth: true
              Label { text: "Exclude · connect directly"; font.pixelSize: Style.font.caption }
              Controls.ScrollView {
                Layout.fillWidth: true
                Layout.preferredHeight: Style.space(115)
                contentWidth: availableWidth
                clip: true
                Editor { id: excludeEditor; placeholderText: "bank.ir\nhttps://example.ir\n198.51.100.0/24" }
              }
            }
          }
          Action {
            text: "Save settings without connecting"
            enabled: !root.deviceBusy && !!root.deviceChoice
            onClicked: root.saveDeviceConnection(false)
          }
          Ui.PanelSeparator { Layout.fillWidth: true }
          Action {
            text: root.legacyRoutingOpen ? "Hide per-app executable rules" : "Per-app executable rules"
            onClicked: root.legacyRoutingOpen = !root.legacyRoutingOpen
          }
      ColumnLayout {
        spacing: Style.space(10)
        Layout.fillWidth: true
        enabled: !worker.running
        visible: root.legacyRoutingOpen
        Label {
          Layout.fillWidth: true
          text: strings.t("systemHelp")
          font.pixelSize: Style.font.caption
          opacity: 0.7
        }
        Label {
          Layout.fillWidth: true
          text: root.selectedApp ? strings.t("target").arg(root.isolateBidi(root.selectedApp.label)).arg(root.isolateBidi(profile.currentText)) : strings.t("selectFirst")
          horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
        }
        Label {
          Layout.fillWidth: true
          visible: !!root.selectedApp?.path
          text: root.selectedApp?.path || ""
        }
        Field {
          id: binary
          Layout.fillWidth: true
          placeholderText: strings.t("binary")
        }
        RowLayout {
          Layout.fillWidth: true
          spacing: Style.space(8)
          Action {
            text: strings.t("saveRule")
            enabled: root.hasPair && binary.length > 0
            onClicked: root.invoke("system", [app.currentValue, profile.currentValue, binary.text])
          }
          Action {
            text: strings.t("removeRule")
            enabled: !!root.selectedApp?.path
            onClicked: root.invoke("clear-system", [app.currentValue])
          }
        }
        Action { text: strings.t("exportSystem"); onClicked: root.invoke("export-system", []) }
      }
          }
        }
      }
      Controls.ScrollView {
        id: engineScroll
        Layout.fillWidth: true
        Layout.preferredHeight: Math.min(engineBody.implicitHeight,
          Math.max(Style.space(180), Math.min(Style.space(660), (panel.screen?.height ?? 900) - Style.space(200))))
        visible: root.activeTab === 3
        contentWidth: availableWidth
        contentHeight: engineBody.implicitHeight
        clip: true
        Controls.ScrollBar.horizontal.policy: Controls.ScrollBar.AlwaysOff
        ColumnLayout {
        id: engineBody
        width: engineScroll.availableWidth
        spacing: Style.space(14)
        NativeViews.EngineManager {
          Layout.fillWidth: true
          bridge: nativeEngines
          onDetailsOpened: Qt.callLater(() => { if (engineScroll.contentItem) engineScroll.contentItem.contentY = 0 })
        }
        Action {
          id: legacyEngineToggle
          property bool expanded: false
          text: expanded ? "Hide legacy engine tools" : "Legacy engine tools…"
          onClicked: { expanded = !expanded; if (expanded && !worker.running && !nativeEngines.busy) root.invoke("list", []) }
        }
        ColumnLayout {
        Layout.fillWidth: true
        visible: legacyEngineToggle.expanded
        spacing: Style.space(14)
        Label {
          Layout.fillWidth: true
          text: "Connection engines"
          font.pixelSize: Style.font.subtitle
          font.bold: true
        }
        Label {
          Layout.fillWidth: true
          text: "Optional tools for supported connections. Most users do not need to change these settings."
          font.pixelSize: Style.font.caption
          opacity: 0.7
        }
        Repeater {
          model: root.cores
          ColumnLayout {
            required property var modelData
            Layout.fillWidth: true
            spacing: Style.space(6)
            RowLayout {
              Layout.fillWidth: true
              Label {
                text: modelData.engine
                font.bold: true
                Layout.fillWidth: true
              }
              Label {
                text: !root.engineRuntime.known ? "Status unknown" : (root.engineRuntime.engines[modelData.engine] || 0) > 0
                  ? "Running · " + root.engineRuntime.engines[modelData.engine] + " connections" : (modelData.path ? "Ready · starts on demand" : "Not installed")
                opacity: 0.8
              }
              Action {
                Layout.fillWidth: false
                text: "Choose executable…"
                enabled: !worker.running && !nativeEngines.busy
                onClicked: root.openFilePicker("core", modelData.engine)
              }
              Action {
                Layout.fillWidth: false
                text: modelData.path ? "Install system package" : "Install"
                enabled: !worker.running && !nativeEngines.busy
                onClicked: root.invoke("core-install", [modelData.engine])
              }
            }
            Label {
              Layout.fillWidth: true
              text: modelData.version || "No core found"
              font.pixelSize: Style.font.caption
              opacity: 0.7
            }
            Label {
              Layout.fillWidth: true
              text: modelData.path
              font.pixelSize: Style.font.caption
              elide: Text.ElideMiddle
              wrapMode: Text.NoWrap
              opacity: 0.5
            }
            Ui.PanelSeparator { Layout.fillWidth: true }
          }
        }
        Item { Layout.fillHeight: true }
        Action { text: "Refresh installed tools"; enabled: !worker.running && !nativeEngines.busy; onClicked: root.invoke("list", []) }
      }
        Action {
          id: coreStatusToggle
          property bool expanded: false
          text: expanded ? "Hide Core status & rules" : "Core status & route rules…"
          onClicked: {
            expanded = !expanded
            if (expanded) nativeCore.refresh()
          }
        }
        NativeViews.CoreStatus {
          id: coreStatus
          Layout.fillWidth: true
          visible: coreStatusToggle.expanded
          bridge: nativeCore
          showProfiles: true
        }
      }
      }
      Label {
        Layout.fillWidth: true
        visible: worker.running || root.status !== ""
        text: worker.running ? strings.t("working") : root.status
      }
    }
  }
}
