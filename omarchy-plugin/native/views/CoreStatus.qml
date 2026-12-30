import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../handlers" as NativeHandlers

ColumnLayout {
    id: root
    required property var bridge
    property bool showProfiles:false
    NativeHandlers.ProfileInventoryBridge {
        id:profileInventory
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }

    NativeHandlers.ConnectionBridge {
        id:connectionInventory
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.NativeDiagnosticBridge {
        id:diagnostics
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.GroupInventoryBridge {
        id:groupInventory
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.MetadataImportBridge {
        id:metadataImport
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.MetadataImportBridge {
        id:metadataReimport
        mode:"reimport"
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.ManualConnectionBridge {
        id:manualConnection
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.LegacyMigrationBridge {
        id:legacyMigration
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.SubscriptionInventoryBridge {
        id:subscriptionInventory
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.MonitoringBridge {
        id:monitoring
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    NativeHandlers.ApplicationPreflightBridge {
        id:applicationPreflight
        allowed:root.showProfiles&&root.bridge.report.state==="ready"&&!root.bridge.busy
    }
    function description(state) {
        switch (state) {
        case "unchecked": return qsTr("Core status has not been checked.")
        case "managing": return qsTr("Applying Core service operation…")
        case "installing": return qsTr("Installing Core and verifying service readiness…")
        case "checking": return qsTr("Checking Core…")
        case "ready": return qsTr("Core is responding over local IPC.")
        case "missing": return bridge.report.can_install
            ? qsTr("Core is not installed. Choose Install Core to continue.")
            : qsTr("Core is not installed. No eligible trusted release is available.")
        case "installed_unverified": return qsTr("Core is installed but its service is not verified.")
        case "recovery_required": return qsTr("An interrupted operation requires recovery.")
        case "conflict": return qsTr("An existing installation needs review.")
        case "incompatible": return qsTr("Core uses an incompatible IPC version.")
        case "unresponsive": return qsTr("Core did not respond successfully.")
        case "runtime_unavailable": return qsTr("The user runtime directory is unavailable.")
        case "unsafe_runtime": return qsTr("The runtime directory or socket is unsafe.")
        default: return qsTr("Core status could not be verified.")
        }
    }

    function guidance(code) {
        switch (code) {
        case "TRUST_NOT_CONFIGURED": return qsTr("This build has no trusted release key. Install an official plugin release.")
        case "PAYLOAD_UNAVAILABLE": return qsTr("No bundled release or configured download source is available.")
        case "ARTIFACT_HASH": return qsTr("The bundled release failed its integrity check. Obtain a fresh official plugin release.")
        case "DOWNLOAD_FAILED": return qsTr("The release could not be downloaded. Check your network and try again.")
        case "INSTALL_CONFLICT": return qsTr("An existing installation conflicts with this release. Review it before retrying.")
        case "SERVICE_NOT_READY": return qsTr("The installed service did not reach verified readiness. Refresh to see the current state.")
        case "BOOTSTRAP_UNAVAILABLE": return qsTr("The plugin's Bootstrap executable is unavailable. Check the plugin package.")
        case "RECOVERY_REQUIRED": return qsTr("An interrupted operation must be recovered before continuing.")
        default: return ""
        }
    }

    Text {
        Layout.fillWidth: true
        text: qsTr("RoxiProxy Core (Rust)")
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        font.bold: true
    }
    Text {
        Layout.fillWidth: true
        text: root.description(root.bridge.report.state)
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    Text {
        Layout.fillWidth: true
        visible: root.bridge.report.state === "ready"
        text: qsTr("Version: %1").arg(root.bridge.report.core_version || "")
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
    }
    Text {
        Layout.fillWidth: true
        visible: !!root.bridge.report.detail && root.bridge.report.state !== "ready"
        text: root.bridge.report.detail || ""
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        opacity: 0.65
        wrapMode: Text.Wrap
    }
    Text {
        Layout.fillWidth: true
        visible: root.bridge.report.state === "missing" && !!root.bridge.report.installation && !root.bridge.report.can_install
        text: qsTr("Release %1 is unavailable for installation.").arg(root.bridge.report.installation?.version || "")
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    Text {
        Layout.fillWidth: true
        visible: text.length > 0
        text: root.guidance(root.bridge.installError || root.bridge.report.detail)
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    Text {
        Layout.fillWidth: true
        visible: !!root.bridge.report.ipc_protocol
        text: qsTr("Negotiated IPC protocol: v%1").arg(root.bridge.report.ipc_protocol || "")
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
    }
    ServiceManagement {
        Layout.fillWidth: true
        bridge: root.bridge
    }
    CoreMaintenance {
        Layout.fillWidth: true
        bridge: root.bridge
    }
    InstallationProgress {
        Layout.fillWidth: true
        bridge: root.bridge
    }
    InstallerHistory {
        Layout.fillWidth: true
        bridge: root.bridge
    }
    InstallConsent {
        Layout.fillWidth: true
        bridge: root.bridge
    }
    Text {
        Layout.fillWidth: true
        visible: !!root.bridge.installError
        text: qsTr("Last installation failed (%1). Refresh and review the current status before retrying.").arg(root.bridge.installError)
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        wrapMode: Text.Wrap
    }
    Text {
        Layout.fillWidth: true
        visible: root.bridge.takingLonger
        text: qsTr("Operation is taking longer than expected. Do not start another operation.")
        textFormat: Text.PlainText
        color: Commons.Color.popups.text
        wrapMode: Text.Wrap
    }
    Ui.Button {
        Layout.fillWidth: true
        text: root.bridge.installError ? qsTr("Refresh and review") : qsTr("Refresh Core status")
        bordered: true
        focusable: true
        foreground: Commons.Color.popups.text
        enabled: !root.bridge.busy
        onClicked: root.bridge.refresh()
    }
    ConnectionInventory {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:connectionInventory
    }
    NativeDiagnostics {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:diagnostics
        profileBridge:profileInventory
    }
    ApplicationPreflight {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:applicationPreflight
        profileBridge:profileInventory
    }
    Monitoring {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:monitoring
        groupBridge:groupInventory
    }
    GroupInventory {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:groupInventory
        profileBridge:profileInventory
    }
    MetadataImport {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:metadataImport
    }
    MetadataImport {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:metadataReimport
    }
    ManualConnection {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:manualConnection
        profileBridge:profileInventory
    }
    LegacyMigration {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:legacyMigration
        profileBridge:profileInventory
        groupBridge:groupInventory
    }
    SubscriptionInventory {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:subscriptionInventory
    }
    ProfileInventory {
        Layout.fillWidth:true
        visible:root.showProfiles
        bridge:profileInventory
    }
    Text {
        Layout.fillWidth: true
        text: qsTr("Core health does not mean proxy or internet connectivity. Existing proxy controls still use the legacy backend.")
        color: Commons.Color.popups.text
        textFormat: Text.PlainText
        opacity: 0.65
        wrapMode: Text.Wrap
    }
}
