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
    property bool confirmed: false
    property bool waitingForRefresh: false
    property string legacyDir: ""
    readonly property int maxVisibleRows: 25

    readonly property color ink: Commons.Color.popups.text
    readonly property bool dark: ink.r + ink.g + ink.b > 1.5
    readonly property color accent: dark ? "#8bd5b5" : "#16694b"
    readonly property color warn: dark ? "#f2c97d" : "#8a5a00"
    readonly property color danger: dark ? "#f4a6a6" : "#ad3030"

    Commons.Translations { id: strings; directory: Qt.resolvedUrl("../../i18n") }

    function previewMigration() {
        confirmed = false
        return bridge.previewMigration(legacyDir)
    }

    function applyMigration() {
        const accepted = bridge.applyMigration(legacyDir, confirmed)
        if (accepted) confirmed = false
        return accepted
    }

    function statusLabel(status) {
        switch (status) {
        case "create": return strings.t("legacyMigration.statusCreate")
        case "already_migrated": return strings.t("legacyMigration.statusAlreadyMigrated")
        case "unsupported_needs_review": return strings.t("legacyMigration.statusUnsupported")
        case "conflict": return strings.t("legacyMigration.statusConflict")
        default: return status || ""
        }
    }

    function statusColor(status) {
        switch (status) {
        case "create": return root.accent
        case "unsupported_needs_review": return root.warn
        case "conflict": return root.danger
        default: return root.ink
        }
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
        bordered: true
        focusable: true
        enabled: !root.bridge.busy
        onClicked: root.expanded = !root.expanded
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: !root.collapsible || root.expanded
        spacing: Commons.Style.space(6)

        Text {
            Layout.fillWidth: true
            color: root.ink
            opacity: 0.8
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            text: strings.t("legacyMigration.intro")
        }

        Ui.Button {
            Layout.fillWidth: true
            text: root.bridge.busy ? strings.t("legacyMigration.working") : strings.t("legacyMigration.preview")
            foreground: root.ink
            bordered: true
            focusable: true
            enabled: root.bridge.allowed && !root.bridge.busy && !root.bridge.reviewBlocked
            onClicked: root.previewMigration()
        }

        Text {
            Layout.fillWidth: true
            visible: !!root.bridge.error
            textFormat: Text.PlainText
            color: root.danger
            wrapMode: Text.Wrap
            text: root.bridge.error ? root.errorText(root.bridge.error) : ""
        }

        Text {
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
            bordered: true
            focusable: true
            enabled: !!root.profileBridge && root.profileBridge.allowed && !root.profileBridge.busy
            onClicked: {
                if (root.refreshCoreState()) {
                    root.waitingForRefresh = true
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            visible: !!root.bridge.preview
            radius: Commons.Style.space(6)
            color: "transparent"
            border.width: 1
            border.color: root.bridge.preview?.counts?.conflicts > 0 ? root.danger : root.accent
            implicitHeight: previewCol.implicitHeight + Commons.Style.space(16)

            ColumnLayout {
                id: previewCol
                anchors.fill: parent
                anchors.margins: Commons.Style.space(8)
                spacing: Commons.Style.space(4)

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    font.bold: true
                    wrapMode: Text.Wrap
                    text: root.bridge.preview
                        ? strings.t("legacyMigration.countsSummary")
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.counts.create))
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.counts.already_migrated))
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.counts.unsupported_needs_review))
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.counts.conflicts))
                        : ""
                }

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.75
                    wrapMode: Text.Wrap
                    text: root.bridge.preview
                        ? strings.t("legacyMigration.sourceMeta")
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.source_bytes))
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.existing_schema_version))
                        : ""
                }

                Text {
                    Layout.fillWidth: true
                    visible: (root.bridge.preview?.counts?.conflicts ?? 0) > 0
                    textFormat: Text.PlainText
                    color: root.danger
                    wrapMode: Text.Wrap
                    text: strings.t("legacyMigration.conflictNotice")
                }

                Text {
                    Layout.fillWidth: true
                    visible: !!root.bridge.preview &&
                        root.bridge.preview.counts.conflicts === 0 &&
                        root.bridge.preview.counts.create === 0
                    textFormat: Text.PlainText
                    color: root.ink
                    wrapMode: Text.Wrap
                    text: strings.t("legacyMigration.nothingToCreate")
                }

                Text {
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
                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            color: root.ink
                            elide: Text.ElideRight
                            text: modelData.label + (modelData.protocol ? " · " + modelData.protocol : "")
                        }
                        Text {
                            textFormat: Text.PlainText
                            color: root.statusColor(modelData.status)
                            text: root.statusLabel(modelData.status) + (modelData.reason ? " (" + modelData.reason + ")" : "")
                        }
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: root.overflowCount(root.bridge.preview?.profiles) > 0
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.7
                    text: strings.t("legacyMigration.moreItems")
                        .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.profiles)))
                }

                Text {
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
                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            color: root.ink
                            elide: Text.ElideRight
                            text: root.groupKindLabel(modelData.kind) + " · " + modelData.label
                        }
                        Text {
                            textFormat: Text.PlainText
                            color: root.statusColor(modelData.status)
                            text: root.statusLabel(modelData.status)
                        }
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: root.overflowCount(root.bridge.preview?.groups) > 0
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.7
                    text: strings.t("legacyMigration.moreItems")
                        .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.groups)))
                }

                Text {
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
                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            color: root.ink
                            elide: Text.ElideRight
                            text: modelData.label_override || modelData.app_id
                        }
                        Text {
                            textFormat: Text.PlainText
                            color: root.statusColor(modelData.status)
                            text: root.statusLabel(modelData.status)
                        }
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: root.overflowCount(root.bridge.preview?.apps) > 0
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.7
                    text: strings.t("legacyMigration.moreItems")
                        .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.apps)))
                }

                Text {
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
                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            color: root.ink
                            elide: Text.ElideRight
                            text: root.ruleKindLabel(modelData.kind) +
                                (modelData.matcher ? " · " + modelData.matcher : (modelData.mode ? " · " + modelData.mode : ""))
                        }
                        Text {
                            textFormat: Text.PlainText
                            color: root.statusColor(modelData.status)
                            text: root.statusLabel(modelData.status)
                        }
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: root.overflowCount(root.bridge.preview?.rules) > 0
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.7
                    text: strings.t("legacyMigration.moreItems")
                        .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.rules)))
                }

                Text {
                    Layout.fillWidth: true
                    visible: (root.bridge.preview?.warnings?.length ?? 0) > 0
                    textFormat: Text.PlainText
                    color: root.warn
                    font.bold: true
                    text: strings.t("legacyMigration.warningsHeading")
                        .arg(Commons.I18n.formatNumber(root.bridge.preview?.warnings?.length ?? 0))
                }
                Repeater {
                    model: root.sliceItems(root.bridge.preview?.warnings)
                    delegate: Text {
                        required property var modelData
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        color: root.warn
                        wrapMode: Text.Wrap
                        text: modelData.code + " (" + Commons.I18n.formatNumber(modelData.count) + "): " + modelData.message
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: root.overflowCount(root.bridge.preview?.warnings) > 0
                    textFormat: Text.PlainText
                    color: root.warn
                    opacity: 0.8
                    text: strings.t("legacyMigration.moreItems")
                        .arg(Commons.I18n.formatNumber(root.overflowCount(root.bridge.preview?.warnings)))
                }
            }
        }

        Controls.CheckBox {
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
            bordered: true
            focusable: true
            enabled: root.bridge.canApply && root.confirmed
            onClicked: root.applyMigration()
        }

        Rectangle {
            Layout.fillWidth: true
            visible: !!root.bridge.receipt
            radius: Commons.Style.space(6)
            color: "transparent"
            border.width: 1
            border.color: root.accent
            implicitHeight: receiptCol.implicitHeight + Commons.Style.space(16)

            ColumnLayout {
                id: receiptCol
                anchors.fill: parent
                anchors.margins: Commons.Style.space(8)
                spacing: Commons.Style.space(4)

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.accent
                    font.bold: true
                    wrapMode: Text.Wrap
                    text: root.bridge.receipt
                        ? strings.t("legacyMigration.receiptSummary")
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.target_schema_version))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_profiles))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_profile_groups))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_app_groups))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_apps))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.created_route_rules))
                        : ""
                }

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    wrapMode: Text.Wrap
                    text: root.bridge.receipt
                        ? strings.t("legacyMigration.receiptFlags")
                            .arg(root.bridge.receipt.updated_whole_device_policy ? strings.t("legacyMigration.yes") : strings.t("legacyMigration.no"))
                            .arg(root.bridge.receipt.updated_route_rule_settings ? strings.t("legacyMigration.yes") : strings.t("legacyMigration.no"))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.already_migrated))
                            .arg(Commons.I18n.formatNumber(root.bridge.receipt.unsupported_needs_review))
                        : ""
                }

                Text {
                    Layout.fillWidth: true
                    visible: !!root.bridge.receipt?.backup_dir
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.8
                    wrapMode: Text.WrapAnywhere
                    text: root.bridge.receipt?.backup_dir
                        ? strings.t("legacyMigration.receiptBackup").arg(root.bridge.receipt.backup_dir)
                        : ""
                }

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.8
                    wrapMode: Text.Wrap
                    text: strings.t("legacyMigration.receiptUntouched")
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
