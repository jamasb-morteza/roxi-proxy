import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id: root
    required property var bridge
    property var profileBridge: null
    property var groupBridge: null
    property bool collapsible: true
    property bool expanded: false
    property bool detailsExpanded: false
    property bool showBackupPath: false
    property bool confirmed: false
    property bool waitingForRefresh: false
    property string legacyDir: ""
    readonly property int maxVisibleRows: 25

    readonly property color ink: Commons.Color.popups.text
    readonly property bool dark: ink.r + ink.g + ink.b > 1.5
    readonly property color accent: dark ? "#8bd5b5" : "#16694b"
    readonly property color muted: dark ? "#b8c0cc" : "#555d69"
    readonly property color danger: dark ? "#f4a6a6" : "#ad3030"
    spacing: 6

    Commons.Translations { id: strings; directory: Qt.resolvedUrl("../../i18n") }

    function previewMigration() {
        confirmed = false
        detailsExpanded = false
        showBackupPath = false
        return bridge.previewMigration(legacyDir)
    }

    function applyMigration() {
        const accepted = bridge.applyMigration(legacyDir, confirmed)
        if (accepted) {
            confirmed = false
            detailsExpanded = false
            showBackupPath = false
        }
        return accepted
    }

    function isolateLabel(value) {
        return "\u2068" + String(value ?? "") + "\u2069"
    }

    function countCreate(items) {
        if (!Array.isArray(items)) return 0
        let n = 0
        for (let i = 0; i < items.length; i++) {
            if (items[i].status === "create") n++
        }
        return n
    }

    function totalItems(preview) {
        if (!preview) return 0
        return preview.profiles.length + preview.groups.length + preview.apps.length + preview.rules.length
    }

    function statusHeadline(preview) {
        if (!preview) return ""
        if (preview.counts.conflicts > 0) return strings.t("legacyMigration.statusConflict")
        if (preview.counts.create === 0) return strings.t("legacyMigration.statusUpToDate")
        return strings.t("legacyMigration.statusReady")
            .arg(Commons.I18n.formatNumber(preview.counts.create))
    }

    function breakdownText(preview) {
        if (!preview || preview.counts.create === 0) return ""
        return strings.t("legacyMigration.statusReadyBreakdown")
            .arg(Commons.I18n.formatNumber(countCreate(preview.profiles)))
            .arg(Commons.I18n.formatNumber(countCreate(preview.groups)))
            .arg(Commons.I18n.formatNumber(countCreate(preview.apps)))
            .arg(Commons.I18n.formatNumber(countCreate(preview.rules)))
    }

    function statusLabel(status) {
        switch (status) {
        case "create": return strings.t("legacyMigration.statusCreate")
        case "already_migrated": return strings.t("legacyMigration.statusAlreadyMigrated")
        case "unsupported_needs_review": return strings.t("legacyMigration.statusUnsupported")
        case "conflict": return strings.t("legacyMigration.statusConflict")
        default: return ""
        }
    }

    function statusColor(status) {
        switch (status) {
        case "create": return root.accent
        case "conflict": return root.danger
        default: return root.muted
        }
    }

    function friendlyReason(reason) {
        switch (reason) {
        case "ssh_missing_pinned_host_key":
        case "ssh_missing_private_key_path":
            return strings.t("legacyMigration.reasonSshHostKey")
        case "unsupported_transport":
            return strings.t("legacyMigration.reasonUnsupportedTransport")
        case "unsupported_protocol":
        case "unsupported_engine":
        case "unsupported_shadowsocks_method":
        case "unsupported_shadowsocks_plugin":
        case "unsupported_vless_flow":
        case "unsupported_alpn":
        case "unsupported_tls_fingerprint":
        case "unsupported_security":
            return strings.t("legacyMigration.reasonUnsupportedProtocol")
        case "chained_outbound_not_supported":
            return strings.t("legacyMigration.reasonChainedOutbound")
        case "insecure_tls_refused":
            return strings.t("legacyMigration.reasonInsecureTls")
        case "invalid_legacy_profile_config":
        case "invalid_label":
            return strings.t("legacyMigration.reasonInvalidConfig")
        case "profile_id_conflict":
        case "profile_id_collision":
        case "profile_group_conflict":
        case "app_group_conflict":
        case "application_conflict":
        case "whole_device_policy_conflict":
        case "route_rule_settings_conflict":
        case "route_rule_conflict":
            return strings.t("legacyMigration.reasonConflict")
        default:
            return reason ? strings.t("legacyMigration.reasonInvalidConfig") : ""
        }
    }

    function friendlyNotes(preview) {
        if (!preview || !Array.isArray(preview.warnings)) return []
        let sshSkipped = 0
        let transportSkipped = 0
        let protocolSkipped = 0
        let otherProfileSkipped = 0
        let subsExcluded = 0
        let unassignedRules = 0
        let iranNeedsList = false
        let processRules = 0
        let invalidRules = 0
        let automaticRules = 0
        let otherCount = 0

        for (let i = 0; i < preview.warnings.length; i++) {
            const w = preview.warnings[i]
            const c = w.count || 0
            switch (w.code) {
            case "group_member_not_migrated":
                break
            case "ssh_missing_pinned_host_key":
            case "ssh_missing_private_key_path":
                sshSkipped += c
                break
            case "unsupported_transport":
                transportSkipped += c
                break
            case "unsupported_protocol":
            case "unsupported_engine":
            case "unsupported_shadowsocks_method":
            case "unsupported_shadowsocks_plugin":
            case "unsupported_vless_flow":
            case "unsupported_alpn":
            case "unsupported_tls_fingerprint":
            case "unsupported_security":
                protocolSkipped += c
                break
            case "chained_outbound_not_supported":
            case "insecure_tls_refused":
            case "invalid_legacy_profile_config":
                otherProfileSkipped += c
                break
            case "legacy_subscription_urls_not_migrated":
                subsExcluded += c
                break
            case "referenced_profile_not_migrated":
                unassignedRules += c
                break
            case "legacy_iran_ruleset_requires_bundle_import":
                iranNeedsList = true
                break
            case "legacy_system_process_rule_not_migrated":
                processRules += c
                break
            case "invalid_legacy_route_rule":
                invalidRules += c
                break
            case "legacy_automatic_saved_profile_not_applied":
                automaticRules += c
                break
            default:
                otherCount += c
                break
            }
        }

        const out = []
        if (sshSkipped > 0) out.push(strings.t("legacyMigration.noteSshSkipped").arg(Commons.I18n.formatNumber(sshSkipped)))
        if (transportSkipped > 0) out.push(strings.t("legacyMigration.noteTransportSkipped").arg(Commons.I18n.formatNumber(transportSkipped)))
        if (protocolSkipped > 0) out.push(strings.t("legacyMigration.noteProtocolSkipped").arg(Commons.I18n.formatNumber(protocolSkipped)))
        if (otherProfileSkipped > 0) out.push(strings.t("legacyMigration.noteOtherProfileSkipped").arg(Commons.I18n.formatNumber(otherProfileSkipped)))
        if (subsExcluded > 0) out.push(strings.t("legacyMigration.noteSubscriptionsExcluded").arg(Commons.I18n.formatNumber(subsExcluded)))
        if (unassignedRules > 0) out.push(strings.t("legacyMigration.noteUnassignedRules").arg(Commons.I18n.formatNumber(unassignedRules)))
        if (iranNeedsList) out.push(strings.t("legacyMigration.noteIranList"))
        if (processRules > 0) out.push(strings.t("legacyMigration.noteSystemProcessRules").arg(Commons.I18n.formatNumber(processRules)))
        if (invalidRules > 0) out.push(strings.t("legacyMigration.noteInvalidRouteRules").arg(Commons.I18n.formatNumber(invalidRules)))
        if (automaticRules > 0) out.push(strings.t("legacyMigration.noteAutomaticAppRules").arg(Commons.I18n.formatNumber(automaticRules)))
        if (otherCount > 0) out.push(strings.t("legacyMigration.noteOther").arg(Commons.I18n.formatNumber(otherCount)))
        return out
    }

    function groupKindLabel(kind) {
        return kind === "profile_group"
            ? strings.t("legacyMigration.groupProfile")
            : strings.t("legacyMigration.groupApp")
    }

    function ruleKindLabel(kind) {
        switch (kind) {
        case "whole_device_policy": return strings.t("legacyMigration.ruleWholeDevice")
        case "route_rule_settings": return strings.t("legacyMigration.ruleSettings")
        default: return strings.t("legacyMigration.ruleEntry")
        }
    }

    function errorText(code) {
        switch (code) {
        case "PROFILE_NOT_FOUND": return strings.t("legacyMigration.notFound")
        case "PROFILE_CONFLICT": return strings.t("legacyMigration.conflict")
        case "CONSENT_REQUIRED": return strings.t("legacyMigration.consentRequired")
        case "INVALID_LEGACY_DIR": return strings.t("legacyMigration.invalidDir")
        case "INVALID_PROFILE": return strings.t("legacyMigration.invalidProfile")
        case "PROVIDER_STORAGE_ERROR": return strings.t("legacyMigration.storageFailed")
        case "PROVIDER_STORAGE_BUSY": return strings.t("legacyMigration.storageBusy")
        case "PROVIDER_STORAGE_CAPACITY": return strings.t("legacyMigration.storageCapacity")
        case "PROVIDER_SCHEMA_UNSUPPORTED": return strings.t("legacyMigration.schemaUnsupported")
        case "MIGRATION_CLI_UNAVAILABLE": return strings.t("legacyMigration.cliUnavailable")
        case "MIGRATION_TIMEOUT": return strings.t("legacyMigration.timeout")
        case "INVALID_RESPONSE": return strings.t("legacyMigration.invalidResponse")
        case "PROFILE_REFRESH_FAILED": return strings.t("legacyMigration.refreshFailed")
        default: return strings.t("legacyMigration.failed").arg(code)
        }
    }

    function sliceItems(items) {
        return Array.isArray(items) ? items.slice(0, root.maxVisibleRows) : []
    }

    function overflowCount(items) {
        return Array.isArray(items) && items.length > root.maxVisibleRows
            ? items.length - root.maxVisibleRows
            : 0
    }

    function refreshCoreState() {
        if (!root.profileBridge || !root.profileBridge.load) return false
        if (!root.profileBridge.load(null)) return false
        if (root.groupBridge && root.groupBridge.load) root.groupBridge.load(null)
        return true
    }

    Ui.Button {
        Layout.fillWidth: true
        visible: root.collapsible
        text: root.expanded ? strings.t("legacyMigration.toggleHide") : strings.t("legacyMigration.toggleShow")
        foreground: root.ink
        bordered: false
        background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
        focusable: true
        enabled: !root.bridge.busy
        opacity: enabled ? 1.0 : 0.45
        onClicked: root.expanded = !root.expanded
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: !root.collapsible || root.expanded
        spacing: Commons.Style.space(6)

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            color: root.muted
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            text: strings.t("legacyMigration.intro")
        }

        Ui.Button {
            Layout.fillWidth: true
            text: root.bridge.busy ? strings.t("legacyMigration.working") : strings.t("legacyMigration.preview")
            foreground: root.ink
            bordered: false
            background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
            focusable: true
            enabled: root.bridge.allowed && !root.bridge.busy && !root.bridge.reviewBlocked
            opacity: enabled ? 1.0 : 0.45
            onClicked: root.previewMigration()
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: !!root.bridge.error
            textFormat: Text.PlainText
            color: root.danger
            wrapMode: Text.Wrap
            text: root.bridge.error ? root.errorText(root.bridge.error) : ""
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.bridge.notice === "unconfirmed" || root.bridge.reviewBlocked
            textFormat: Text.PlainText
            color: root.danger
            wrapMode: Text.Wrap
            text: strings.t("legacyMigration.unconfirmed")
        }

        Ui.Button {
            Layout.fillWidth: true
            visible: root.bridge.reviewBlocked
            text: strings.t("legacyMigration.refreshState")
            foreground: root.ink
            bordered: false
            background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
            focusable: true
            enabled: !!root.profileBridge && root.profileBridge.allowed && !root.profileBridge.busy
            opacity: enabled ? 1.0 : 0.45
            onClicked: {
                if (root.refreshCoreState()) {
                    root.waitingForRefresh = true
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            visible: !!root.bridge.preview
            radius: 10
            color: root.bridge.preview?.counts?.conflicts > 0
                ? Qt.rgba(root.danger.r, root.danger.g, root.danger.b, 0.10)
                : Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.05)
            implicitHeight: previewCol.implicitHeight + 24

            ColumnLayout {
                id: previewCol
                anchors.fill: parent
                anchors.margins: 12
                spacing: 6

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.bridge.preview?.counts?.conflicts > 0
                        ? root.danger
                        : (root.bridge.preview?.counts?.create > 0 ? root.accent : root.ink)
                    font.bold: true
                    wrapMode: Text.Wrap
                    text: root.statusHeadline(root.bridge.preview)
                }

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    visible: text.length > 0
                    textFormat: Text.PlainText
                    color: root.muted
                    wrapMode: Text.Wrap
                    text: root.breakdownText(root.bridge.preview)
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    visible: root.friendlyNotes(root.bridge.preview).length > 0
                    spacing: Commons.Style.space(3)

                    Text {
                        font.family: Commons.Style.font.family
                        font.pixelSize: Commons.Style.font.body
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        color: root.ink
                        font.bold: true
                        text: strings.t("legacyMigration.noteHeading")
                    }

                    Repeater {
                        model: root.friendlyNotes(root.bridge.preview)
                        delegate: Text {
                            required property string modelData
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            color: root.muted
                            wrapMode: Text.Wrap
                            text: "• " + modelData
                        }
                    }
                }

                Ui.Button {
                    Layout.fillWidth: true
                    visible: root.totalItems(root.bridge.preview) > 0
                    text: root.detailsExpanded
                        ? strings.t("legacyMigration.hideDetails")
                        : strings.t("legacyMigration.showDetails")
                            .arg(Commons.I18n.formatNumber(root.totalItems(root.bridge.preview)))
                    foreground: root.muted
                    bordered: false
                    focusable: true
                    onClicked: root.detailsExpanded = !root.detailsExpanded
                }

                Flickable {
                    id: detailsFlick
                    Layout.fillWidth: true
                    Layout.preferredHeight: root.detailsExpanded
                        ? Math.min(detailsCol.implicitHeight, Commons.Style.space(240))
                        : 0
                    visible: root.detailsExpanded
                    contentWidth: width
                    contentHeight: detailsCol.implicitHeight
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    Controls.ScrollBar.vertical: Controls.ScrollBar { policy: Controls.ScrollBar.AsNeeded }

                    ColumnLayout {
                        id: detailsCol
                        width: detailsFlick.width
                        spacing: Commons.Style.space(4)

                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: (root.bridge.preview?.profiles?.length ?? 0) > 0
                            textFormat: Text.PlainText
                            color: root.ink
                            font.bold: true
                            text: strings.t("legacyMigration.profilesHeading")
                                .arg(Commons.I18n.formatNumber(root.bridge.preview?.profiles?.length ?? 0))
                        }
                        Repeater {
                            model: root.sliceItems(root.bridge.preview?.profiles)
                            delegate: RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: Commons.Style.space(6)
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    color: root.ink
                                    horizontalAlignment: root.LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                                    elide: Text.ElideRight
                                    text: root.isolateLabel(modelData.label)
                                }
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    Layout.alignment: Qt.AlignVCenter
                                    textFormat: Text.PlainText
                                    color: root.statusColor(modelData.status)
                                    text: modelData.reason
                                        ? root.statusLabel(modelData.status) + " · " + root.friendlyReason(modelData.reason)
                                        : root.statusLabel(modelData.status)
                                }
                            }
                        }
                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: root.overflowCount(root.bridge.preview?.profiles) > 0
                            textFormat: Text.PlainText
                            color: root.muted
                            text: strings.t("legacyMigration.moreItems")
                                .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.profiles)))
                        }

                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: (root.bridge.preview?.groups?.length ?? 0) > 0
                            textFormat: Text.PlainText
                            color: root.ink
                            font.bold: true
                            text: strings.t("legacyMigration.groupsHeading")
                                .arg(Commons.I18n.formatNumber(root.bridge.preview?.groups?.length ?? 0))
                        }
                        Repeater {
                            model: root.sliceItems(root.bridge.preview?.groups)
                            delegate: RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: Commons.Style.space(6)
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    color: root.ink
                                    horizontalAlignment: root.LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                                    elide: Text.ElideRight
                                    text: root.groupKindLabel(modelData.kind) + " · " + root.isolateLabel(modelData.label)
                                }
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    textFormat: Text.PlainText
                                    color: root.statusColor(modelData.status)
                                    text: root.statusLabel(modelData.status)
                                }
                            }
                        }
                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: root.overflowCount(root.bridge.preview?.groups) > 0
                            textFormat: Text.PlainText
                            color: root.muted
                            text: strings.t("legacyMigration.moreItems")
                                .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.groups)))
                        }

                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: (root.bridge.preview?.apps?.length ?? 0) > 0
                            textFormat: Text.PlainText
                            color: root.ink
                            font.bold: true
                            text: strings.t("legacyMigration.appsHeading")
                                .arg(Commons.I18n.formatNumber(root.bridge.preview?.apps?.length ?? 0))
                        }
                        Repeater {
                            model: root.sliceItems(root.bridge.preview?.apps)
                            delegate: RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: Commons.Style.space(6)
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    color: root.ink
                                    horizontalAlignment: root.LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                                    elide: Text.ElideRight
                                    text: root.isolateLabel(modelData.label_override || modelData.app_id)
                                }
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    textFormat: Text.PlainText
                                    color: root.statusColor(modelData.status)
                                    text: root.statusLabel(modelData.status)
                                }
                            }
                        }
                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: root.overflowCount(root.bridge.preview?.apps) > 0
                            textFormat: Text.PlainText
                            color: root.muted
                            text: strings.t("legacyMigration.moreItems")
                                .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.apps)))
                        }

                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: (root.bridge.preview?.rules?.length ?? 0) > 0
                            textFormat: Text.PlainText
                            color: root.ink
                            font.bold: true
                            text: strings.t("legacyMigration.rulesHeading")
                                .arg(Commons.I18n.formatNumber(root.bridge.preview?.rules?.length ?? 0))
                        }
                        Repeater {
                            model: root.sliceItems(root.bridge.preview?.rules)
                            delegate: RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: Commons.Style.space(6)
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    color: root.ink
                                    horizontalAlignment: root.LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                                    elide: Text.ElideRight
                                    text: root.ruleKindLabel(modelData.kind) +
                                        (modelData.matcher ? " · " + root.isolateLabel(modelData.matcher) : (modelData.mode ? " · " + modelData.mode : ""))
                                }
                                Text {
                                    font.family: Commons.Style.font.family
                                    font.pixelSize: Commons.Style.font.body
                                    textFormat: Text.PlainText
                                    color: root.statusColor(modelData.status)
                                    text: root.statusLabel(modelData.status)
                                }
                            }
                        }
                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            visible: root.overflowCount(root.bridge.preview?.rules) > 0
                            textFormat: Text.PlainText
                            color: root.muted
                            text: strings.t("legacyMigration.moreItems")
                                .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.rules)))
                        }
                    }
                }
            }
        }

        ThemedCheckBox {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.bridge.canApply
            text: strings.t("legacyMigration.consent")
            checked: root.confirmed
            onClicked: root.confirmed = checked
        }

        Ui.Button {
            Layout.fillWidth: true
            visible: root.bridge.canApply
            text: strings.t("legacyMigration.apply")
            foreground: root.accent
            bordered: false
            background: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.14)
            focusable: true
            enabled: root.bridge.canApply && root.confirmed
            opacity: enabled ? 1.0 : 0.45
            onClicked: root.applyMigration()
        }

        Rectangle {
            Layout.fillWidth: true
            visible: !!root.bridge.receipt
            radius: 10
            color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.08)
            implicitHeight: receiptCol.implicitHeight + 24

            ColumnLayout {
                id: receiptCol
                anchors.fill: parent
                anchors.margins: 12
                spacing: 6

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.accent
                    font.bold: true
                    wrapMode: Text.Wrap
                    text: strings.t("legacyMigration.receiptHeadline")
                }

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    wrapMode: Text.Wrap
                    text: root.bridge.receipt
                        ? strings.t("legacyMigration.receiptSummary")
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_profiles))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_profile_groups + root.bridge.receipt.created_app_groups))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_apps))
                            .arg(Commons.I18n.formatNumber(
                                (root.bridge.receipt.updated_whole_device_policy ? 1 : 0) +
                                (root.bridge.receipt.updated_route_rule_settings ? 1 : 0) +
                                root.bridge.receipt.created_route_rules))
                        : ""
                }

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.muted
                    wrapMode: Text.Wrap
                    text: root.bridge.receipt
                        ? strings.t("legacyMigration.receiptSkipped")
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.unsupported_needs_review))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.already_migrated))
                        : ""
                }

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.muted
                    wrapMode: Text.Wrap
                    text: strings.t("legacyMigration.receiptUntouched")
                }

                Ui.Button {
                    Layout.fillWidth: true
                    visible: !!root.bridge.receipt?.backup_dir
                    text: root.showBackupPath
                        ? strings.t("legacyMigration.receiptBackupToggleHide")
                        : strings.t("legacyMigration.receiptBackupToggleShow")
                    foreground: root.muted
                    bordered: false
                    focusable: true
                    onClicked: root.showBackupPath = !root.showBackupPath
                }

                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    visible: root.showBackupPath && !!root.bridge.receipt?.backup_dir
                    textFormat: Text.PlainText
                    color: root.muted
                    wrapMode: Text.WrapAnywhere
                    text: root.bridge.receipt?.backup_dir ?? ""
                }
            }
        }
    }

    Connections {
        target: root.bridge
        function onCompleted() {
            if (root.bridge.receipt) {
                root.refreshCoreState()
            }
        }
    }

    Connections {
        target: root.profileBridge
        function onCompleted() {
            if (!root.waitingForRefresh) return
            root.waitingForRefresh = false
            root.bridge.acknowledgeRefresh(root.profileBridge.checked && !root.profileBridge.error)
        }
    }
}
