import QtQuick
import QtQuick.Layouts
import qs.Commons as Commons
import qs.Ui as Ui
import "../handlers" as NativeHandlers

ColumnLayout {
    id: root
    required property var bridge
    property bool showProfiles: false
    property bool advancedExpanded: false
    spacing: Commons.Style.space(8)

    readonly property color ink: Commons.Color.popups.text
    readonly property bool dark: ink.r + ink.g + ink.b > 1.5
    readonly property color accent: dark ? "#8bd5b5" : "#16694b"
    readonly property color warn: dark ? "#f2c97d" : "#8a5a00"
    readonly property color danger: dark ? "#f4a6a6" : "#ad3030"
    readonly property color muted: dark ? "#b8c0cc" : "#555d69"
    readonly property color cardFill: Qt.rgba(ink.r, ink.g, ink.b, 0.04)

    Commons.Translations { id: strings; directory: Qt.resolvedUrl("../../i18n") }

    NativeHandlers.ProfileInventoryBridge {
        id: profileInventory
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.ConnectionBridge {
        id: connectionInventory
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.NativeDiagnosticBridge {
        id: diagnostics
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.GroupInventoryBridge {
        id: groupInventory
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.MetadataImportBridge {
        id: metadataImport
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.MetadataImportBridge {
        id: metadataReimport
        mode: "reimport"
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.ManualConnectionBridge {
        id: manualConnection
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.LegacyMigrationBridge {
        id: legacyMigration
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.SubscriptionInventoryBridge {
        id: subscriptionInventory
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.MonitoringBridge {
        id: monitoring
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.ApplicationPreflightBridge {
        id: applicationPreflight
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }
    NativeHandlers.RouteRulesBridge {
        id: routeRules
        allowed: root.showProfiles && root.bridge.report.state === "ready" && !root.bridge.busy
    }

    function statusDotColor(state) {
        switch (state) {
        case "ready": return root.accent
        case "checking":
        case "installing":
        case "managing":
        case "installed_unverified": return root.warn
        case "recovery_required":
        case "conflict":
        case "incompatible":
        case "unresponsive":
        case "runtime_unavailable":
        case "unsafe_runtime":
        case "error": return root.danger
        default: return root.muted
        }
    }

    function description(state) {
        switch (state) {
        case "unchecked": return strings.t("coreStatus.unchecked")
        case "managing": return strings.t("coreStatus.managing")
        case "installing": return strings.t("coreStatus.installing")
        case "checking": return strings.t("coreStatus.checking")
        case "ready": return strings.t("coreStatus.ready")
        case "missing": return root.bridge.report.can_install
            ? strings.t("coreStatus.missingInstallable")
            : strings.t("coreStatus.missingUnavailable")
        case "installed_unverified": return strings.t("coreStatus.installedUnverified")
        case "recovery_required": return strings.t("coreStatus.recoveryRequired")
        case "conflict": return strings.t("coreStatus.conflict")
        case "incompatible": return strings.t("coreStatus.incompatible")
        case "unresponsive": return strings.t("coreStatus.unresponsive")
        case "runtime_unavailable": return strings.t("coreStatus.runtimeUnavailable")
        case "unsafe_runtime": return strings.t("coreStatus.unsafeRuntime")
        default: return strings.t("coreStatus.error")
        }
    }

    function guidance(code) {
        switch (code) {
        case "TRUST_NOT_CONFIGURED": return strings.t("coreStatus.guidanceTrust")
        case "PAYLOAD_UNAVAILABLE": return strings.t("coreStatus.guidancePayload")
        case "ARTIFACT_HASH": return strings.t("coreStatus.guidanceHash")
        case "DOWNLOAD_FAILED": return strings.t("coreStatus.guidanceDownload")
        case "INSTALL_CONFLICT": return strings.t("coreStatus.guidanceConflict")
        case "SERVICE_NOT_READY": return strings.t("coreStatus.guidanceNotReady")
        case "BOOTSTRAP_UNAVAILABLE": return strings.t("coreStatus.guidanceBootstrap")
        case "RECOVERY_REQUIRED": return strings.t("coreStatus.guidanceRecovery")
        default: return ""
        }
    }

    // Minimal primary status card.
    Rectangle {
        Layout.fillWidth: true
        radius: Commons.Style.space(10)
        color: root.cardFill
        border.width: 0
        implicitHeight: statusCol.implicitHeight + Commons.Style.space(24)

        ColumnLayout {
            id: statusCol
            anchors.fill: parent
            anchors.margins: Commons.Style.space(12)
            spacing: Commons.Style.space(8)

            RowLayout {
                Layout.fillWidth: true
                spacing: Commons.Style.space(8)

                Rectangle {
                    width: 8
                    height: 8
                    radius: 4
                    color: root.statusDotColor(root.bridge.report.state)
                }

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    text: strings.t("coreStatus.title")
                    textFormat: Text.PlainText
                    color: root.ink
                    font.bold: true
                }

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    visible: root.bridge.report.state === "ready" && !!root.bridge.report.core_version
                    text: strings.t("coreStatus.versionBadge").arg(root.bridge.report.core_version || "")
                    textFormat: Text.PlainText
                    color: root.muted
                }
            }

            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                text: root.description(root.bridge.report.state)
                color: root.muted
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }

            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                visible: root.bridge.report.state === "missing" && !!root.bridge.report.installation && !root.bridge.report.can_install
                text: strings.t("coreStatus.releaseUnavailable").arg(root.bridge.report.installation?.version || "")
                color: root.muted
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }

            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                visible: text.length > 0 && root.bridge.report.state !== "ready"
                text: root.guidance(root.bridge.installError || root.bridge.report.detail)
                color: root.muted
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }

            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                visible: !!root.bridge.installError
                text: strings.t("coreStatus.installFailed").arg(root.bridge.installError)
                textFormat: Text.PlainText
                color: root.danger
                wrapMode: Text.Wrap
            }

            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                visible: root.bridge.takingLonger
                text: strings.t("coreStatus.takingLonger")
                textFormat: Text.PlainText
                color: root.warn
                wrapMode: Text.Wrap
            }

            Ui.Button {
                Layout.fillWidth: true
                text: root.bridge.installError ? strings.t("coreStatus.refreshAndReview") : strings.t("coreStatus.refresh")
                bordered: false
                background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.07)
                focusable: true
                foreground: root.ink
                enabled: !root.bridge.busy
                opacity: enabled ? 1.0 : 0.45
                onClicked: root.bridge.refresh()
            }
        }
    }

    // Contextual onboarding / maintenance cards (hidden when ready and idle).
    InstallConsent {
        Layout.fillWidth: true
        bridge: root.bridge
    }
    InstallationProgress {
        Layout.fillWidth: true
        bridge: root.bridge
    }
    CoreMaintenance {
        Layout.fillWidth: true
        bridge: root.bridge
    }

    // Primary user-friendly actions.
    LegacyMigration {
        Layout.fillWidth: true
        visible: root.showProfiles
        bridge: legacyMigration
        profileBridge: profileInventory
        groupBridge: groupInventory
    }
    ManualConnection {
        Layout.fillWidth: true
        visible: root.showProfiles
        bridge: manualConnection
        profileBridge: profileInventory
    }

    // Progressive disclosure for technical service, storage, and diagnostic tools.
    Item { Layout.fillWidth: true; implicitHeight: Commons.Style.space(4) }
    Ui.Button {
        Layout.fillWidth: true
        text: root.advancedExpanded
            ? strings.t("coreStatus.advancedHide")
            : strings.t("coreStatus.advancedShow")
        bordered: false
        background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.045)
        focusable: true
        foreground: root.muted
        onClicked: root.advancedExpanded = !root.advancedExpanded
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: root.advancedExpanded
        spacing: Commons.Style.space(8)

        Ui.PanelSectionHeader {
            Layout.fillWidth: true
            foreground: root.ink
            text: strings.t("coreStatus.sectionService")
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: !!root.bridge.report.ipc_protocol
            text: strings.t("coreStatus.ipcProtocol").arg(root.bridge.report.ipc_protocol || "")
            textFormat: Text.PlainText
            color: root.muted
        }
        ServiceManagement {
            Layout.fillWidth: true
            bridge: root.bridge
        }
        InstallerHistory {
            Layout.fillWidth: true
            bridge: root.bridge
        }

        Item { Layout.fillWidth: true; visible: root.showProfiles; implicitHeight: Commons.Style.space(6) }
        Ui.PanelSectionHeader {
            Layout.fillWidth: true
            visible: root.showProfiles
            foreground: root.ink
            text: strings.t("coreStatus.sectionData")
        }
        ProfileInventory {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: profileInventory
        }
        GroupInventory {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: groupInventory
            profileBridge: profileInventory
        }
        SubscriptionInventory {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: subscriptionInventory
        }
        MetadataImport {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: metadataImport
        }
        MetadataImport {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: metadataReimport
        }
        RouteRules {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: routeRules
        }

        Item { Layout.fillWidth: true; visible: root.showProfiles; implicitHeight: Commons.Style.space(6) }
        Ui.PanelSectionHeader {
            Layout.fillWidth: true
            visible: root.showProfiles
            foreground: root.ink
            text: strings.t("coreStatus.sectionDiagnostics")
        }
        ConnectionInventory {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: connectionInventory
        }
        NativeDiagnostics {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: diagnostics
            profileBridge: profileInventory
        }
        ApplicationPreflight {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: applicationPreflight
            profileBridge: profileInventory
        }
        Monitoring {
            Layout.fillWidth: true
            visible: root.showProfiles
            bridge: monitoring
            groupBridge: groupInventory
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            text: strings.t("coreStatus.footnote")
            color: root.muted
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
    }
}
