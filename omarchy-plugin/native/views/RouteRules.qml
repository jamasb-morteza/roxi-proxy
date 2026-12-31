import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui

ColumnLayout {
    id: root
    required property var bridge
    property bool expanded: false
    property string pendingConfirm: ""
    property string pendingRuleId: ""
    property string draftMode: "global"
    property bool draftLocalBypass: true
    property bool draftIranBypass: true
    property string draftDns: "provider_only"
    property string draftAction: "exclude"
    property string draftMatcher: ""
    property string draftPriority: "100"
    property string queryText: ""
    property bool queryIsDns: false
    property bool queryIsUdp: false
    spacing: Commons.Style.space(6)

    readonly property color ink: Commons.Color.popups.text
    readonly property bool dark: ink.r + ink.g + ink.b > 1.5
    readonly property color accent: dark ? "#8bd5b5" : "#16694b"
    readonly property color warn: dark ? "#f2c97d" : "#8a5a00"
    readonly property color danger: dark ? "#f4a6a6" : "#ad3030"
    readonly property color muted: dark ? "#b8c0cc" : "#555d69"
    readonly property color fieldFill: Qt.rgba(ink.r, ink.g, ink.b, 0.055)
    readonly property bool initialized: !!bridge.snapshot && bridge.snapshot.settings.schema_initialized === true
    readonly property var rules: bridge.snapshot?.rules ?? []
    readonly property var conflicts: bridge.snapshot?.conflicts ?? []

    Commons.Translations { id: strings; directory: Qt.resolvedUrl("../../i18n") }

    function isolateBidi(value) { return "\u2068" + String(value ?? "") + "\u2069" }

    function syncDraftFromSnapshot() {
        if (!bridge.snapshot) return
        const s = bridge.snapshot.settings
        draftMode = s.mode
        draftLocalBypass = s.local_bypass
        draftIranBypass = s.iran_bypass
        draftDns = s.dns_strategy
    }

    function looksLikeIp(text) {
        const t = String(text || "").trim()
        return t.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(t)
    }

    function actionLabel(action) {
        if (action === "include") return strings.t("routeRules.actionInclude")
        if (action === "exclude") return strings.t("routeRules.actionExclude")
        if (action === "block") return strings.t("routeRules.actionBlock")
        return action
    }

    function targetLabel(target) {
        switch (target) {
        case "selected_provider": return strings.t("routeRules.targetProvider")
        case "direct_bypass": return strings.t("routeRules.targetDirect")
        case "loopback_local": return strings.t("routeRules.targetLoopback")
        case "engine_bypass_direct": return strings.t("routeRules.targetEngine")
        case "blocked_fail_closed": return strings.t("routeRules.targetBlocked")
        default: return target
        }
    }

    Connections {
        target: root.bridge
        function onSnapshotChanged() { root.syncDraftFromSnapshot() }
    }

    Ui.Button {
        Layout.fillWidth: true
        text: root.expanded ? strings.t("routeRules.hide") : strings.t("routeRules.show")
        foreground: root.ink
        bordered: false
        background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
        focusable: true
        enabled: root.bridge.allowed
        opacity: enabled ? 1.0 : 0.45
        onClicked: {
            root.expanded = !root.expanded
            if (root.expanded && !root.bridge.snapshot && !root.bridge.busy) {
                root.bridge.load()
            }
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: root.expanded
        spacing: Commons.Style.space(6)

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            text: strings.t("routeRules.subtitle")
            textFormat: Text.PlainText
            color: root.muted
            wrapMode: Text.Wrap
        }

        RowLayout {
            Layout.fillWidth: true
            Ui.Button {
                Layout.fillWidth: true
                text: strings.t("routeRules.refresh")
                foreground: root.ink
                bordered: false
                background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
                enabled: root.bridge.allowed && !root.bridge.busy
                opacity: enabled ? 1.0 : 0.45
                onClicked: root.bridge.load()
            }
            Ui.Button {
                Layout.fillWidth: true
                visible: !!root.bridge.snapshot && !root.initialized
                text: strings.t("routeRules.init")
                foreground: root.ink
                bordered: false
                background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
                enabled: root.bridge.allowed && !root.bridge.busy
                opacity: enabled ? 1.0 : 0.45
                onClicked: { root.pendingConfirm = "init"; root.pendingRuleId = "" }
            }
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: !!root.bridge.error
            text: strings.t("routeRules.error").arg(root.bridge.error)
            textFormat: Text.PlainText
            color: root.danger
            wrapMode: Text.Wrap
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: !!root.bridge.notice
            text: root.bridge.notice === "initialized" ? strings.t("routeRules.noticeInitialized")
                : root.bridge.notice === "settings_saved" ? strings.t("routeRules.noticeSettingsSaved")
                : root.bridge.notice === "rule_added" ? strings.t("routeRules.noticeRuleAdded")
                : strings.t("routeRules.noticeRuleRemoved")
            textFormat: Text.PlainText
            color: root.accent
            wrapMode: Text.Wrap
        }

        // Settings panel when schema v12 is initialized.
        ColumnLayout {
            Layout.fillWidth: true
            visible: root.initialized
            spacing: Commons.Style.space(6)

            ThemedComboBox {
                Layout.fillWidth: true
                model: [strings.t("routeRules.modeGlobal"), strings.t("routeRules.modeIncludeOnly")]
                currentIndex: ["global", "include_only"].indexOf(root.draftMode)
                enabled: !root.bridge.busy
                onActivated: root.draftMode = ["global", "include_only"][currentIndex]
            }

            ThemedComboBox {
                Layout.fillWidth: true
                model: [
                    strings.t("routeRules.dnsProviderOnly"),
                    strings.t("routeRules.dnsSplitByRule"),
                    strings.t("routeRules.dnsBlockAll")
                ]
                currentIndex: ["provider_only", "split_by_rule", "block_all"].indexOf(root.draftDns)
                enabled: !root.bridge.busy
                onActivated: root.draftDns = ["provider_only", "split_by_rule", "block_all"][currentIndex]
            }

            Ui.Toggle {
                Layout.fillWidth: true
                label: strings.t("routeRules.localBypass")
                foreground: root.ink
                checked: root.draftLocalBypass
                enabled: !root.bridge.busy
                onClicked: root.draftLocalBypass = !root.draftLocalBypass
            }

            Ui.Toggle {
                Layout.fillWidth: true
                label: strings.t("routeRules.iranBypass")
                foreground: root.ink
                checked: root.draftIranBypass
                enabled: !root.bridge.busy
                onClicked: root.draftIranBypass = !root.draftIranBypass
            }

            Ui.Button {
                Layout.fillWidth: true
                text: strings.t("routeRules.saveSettings")
                foreground: root.ink
                bordered: false
                background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.07)
                enabled: root.bridge.allowed && !root.bridge.busy
                opacity: enabled ? 1.0 : 0.45
                onClicked: { root.pendingConfirm = "settings"; root.pendingRuleId = "" }
            }

            Rectangle {
                Layout.fillWidth: true
                visible: root.conflicts.length > 0
                radius: 8
                color: Qt.rgba(root.warn.r, root.warn.g, root.warn.b, 0.11)
                implicitHeight: conflictText.implicitHeight + 16
                Text {
                    id: conflictText
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    anchors.fill: parent
                    anchors.margins: 8
                    text: strings.t("routeRules.conflicts").arg(root.conflicts.length) + "\n" +
                        root.conflicts.slice(0, 3).map(c => "• " + root.isolateBidi(c.summary)).join("\n")
                    textFormat: Text.PlainText
                    color: root.warn
                    wrapMode: Text.Wrap
                }
            }

            // Add rule form.
            RowLayout {
                Layout.fillWidth: true
                ThemedComboBox {
                    Layout.preferredWidth: 120
                    model: [
                        strings.t("routeRules.actionInclude"),
                        strings.t("routeRules.actionExclude"),
                        strings.t("routeRules.actionBlock")
                    ]
                    currentIndex: ["include", "exclude", "block"].indexOf(root.draftAction)
                    enabled: !root.bridge.busy
                    onActivated: root.draftAction = ["include", "exclude", "block"][currentIndex]
                }
                Controls.TextField {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    text: root.draftMatcher
                    onTextEdited: root.draftMatcher = text
                    placeholderText: strings.t("routeRules.matcherPlaceholder")
                    color: root.ink
                    placeholderTextColor: root.muted
                    enabled: !root.bridge.busy
                    background: Rectangle { radius: 8; color: root.fieldFill; border.width: parent.activeFocus ? 1.5 : 0; border.color: root.accent }
                }
                Controls.TextField {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.preferredWidth: 64
                    text: root.draftPriority
                    onTextEdited: root.draftPriority = text
                    placeholderText: "100"
                    color: root.ink
                    placeholderTextColor: root.muted
                    enabled: !root.bridge.busy
                    background: Rectangle { radius: 8; color: root.fieldFill; border.width: parent.activeFocus ? 1.5 : 0; border.color: root.accent }
                }
            }

            Ui.Button {
                Layout.fillWidth: true
                text: strings.t("routeRules.addRule")
                foreground: root.ink
                bordered: false
                background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.07)
                enabled: root.bridge.allowed && !root.bridge.busy && root.draftMatcher.trim().length > 0
                opacity: enabled ? 1.0 : 0.45
                onClicked: { root.pendingConfirm = "add"; root.pendingRuleId = "" }
            }

            // Saved rules bounded scroll list.
            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                visible: root.rules.length === 0
                text: strings.t("routeRules.empty")
                textFormat: Text.PlainText
                color: root.muted
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(180, Math.max(44, rulesList.contentHeight + 16))
                visible: root.rules.length > 0
                radius: 10
                color: root.fieldFill

                ListView {
                    id: rulesList
                    anchors.fill: parent
                    anchors.margins: 8
                    clip: true
                    spacing: 6
                    model: root.rules
                    Controls.ScrollBar.vertical: Controls.ScrollBar {}
                    delegate: RowLayout {
                        required property var modelData
                        width: rulesList.width
                        Text {
                            font.family: Commons.Style.font.family
                            font.pixelSize: Commons.Style.font.body
                            Layout.fillWidth: true
                            text: root.actionLabel(modelData.action) + " · " + root.isolateBidi(modelData.matcher) + " (#" + modelData.priority + ")"
                            horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
                            textFormat: Text.PlainText
                            color: root.ink
                            elide: Text.ElideRight
                        }
                        Ui.Button {
                            text: strings.t("routeRules.remove")
                            foreground: root.danger
                            bordered: false
                            background: Qt.rgba(root.danger.r, root.danger.g, root.danger.b, 0.10)
                            enabled: root.bridge.allowed && !root.bridge.busy
                            opacity: enabled ? 1.0 : 0.45
                            onClicked: {
                                root.pendingConfirm = "remove"
                                root.pendingRuleId = modelData.id
                            }
                        }
                    }
                }
            }

            // Destination simulator.
            Item { Layout.fillWidth: true; implicitHeight: 4 }
            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                text: strings.t("routeRules.simulatorTitle")
                textFormat: Text.PlainText
                color: root.ink
                font.bold: true
            }
            RowLayout {
                Layout.fillWidth: true
                Controls.TextField {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    text: root.queryText
                    onTextEdited: root.queryText = text
                    placeholderText: strings.t("routeRules.simulatorPlaceholder")
                    color: root.ink
                    placeholderTextColor: root.muted
                    enabled: !root.bridge.busy
                    background: Rectangle { radius: 8; color: root.fieldFill; border.width: parent.activeFocus ? 1.5 : 0; border.color: root.accent }
                }
                Ui.Button {
                    text: strings.t("routeRules.simulate")
                    foreground: root.ink
                    bordered: false
                    background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.07)
                    enabled: root.bridge.allowed && !root.bridge.busy && root.queryText.trim().length > 0
                    opacity: enabled ? 1.0 : 0.45
                    onClicked: root.bridge.evaluate(
                        root.queryText.trim(),
                        root.looksLikeIp(root.queryText),
                        root.queryIsDns,
                        root.queryIsUdp
                    )
                }
            }
            Text {
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                Layout.fillWidth: true
                visible: !!root.bridge.decision
                text: root.bridge.decision
                    ? strings.t("routeRules.simulationResult")
                        .arg(root.targetLabel(root.bridge.decision.target))
                        .arg(root.isolateBidi(root.bridge.decision.winning_tier))
                        .arg(root.isolateBidi(root.bridge.decision.reason))
                    : ""
                textFormat: Text.PlainText
                color: root.accent
                wrapMode: Text.Wrap
            }
        }

        // Shared explicit consent confirmation strip.
        Rectangle {
            Layout.fillWidth: true
            visible: root.pendingConfirm !== ""
            radius: 10
            color: root.fieldFill
            implicitHeight: confirmCol.implicitHeight + 24
            ColumnLayout {
                id: confirmCol
                anchors.fill: parent
                anchors.margins: 12
                spacing: 8
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    text: root.pendingConfirm === "init" ? strings.t("routeRules.confirmInit")
                        : root.pendingConfirm === "settings" ? strings.t("routeRules.confirmSettings")
                        : root.pendingConfirm === "add" ? strings.t("routeRules.confirmAdd").arg(root.isolateBidi(root.draftMatcher.trim()))
                        : strings.t("routeRules.confirmRemove")
                    textFormat: Text.PlainText
                    color: root.ink
                    wrapMode: Text.Wrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    Ui.Button {
                        Layout.fillWidth: true
                        text: strings.t("routeRules.cancel")
                        foreground: root.ink
                        bordered: false
                        background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
                        onClicked: { root.pendingConfirm = ""; root.pendingRuleId = "" }
                    }
                    Ui.Button {
                        Layout.fillWidth: true
                        text: strings.t("routeRules.confirm")
                        foreground: root.pendingConfirm === "remove" ? root.danger : root.ink
                        bordered: false
                        background: root.pendingConfirm === "remove"
                            ? Qt.rgba(root.danger.r, root.danger.g, root.danger.b, 0.12)
                            : Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.18)
                        enabled: root.bridge.allowed && !root.bridge.busy
                        opacity: enabled ? 1.0 : 0.45
                        onClicked: {
                            const action = root.pendingConfirm
                            const ruleId = root.pendingRuleId
                            root.pendingConfirm = ""
                            root.pendingRuleId = ""
                            if (action === "init") root.bridge.initialize(true)
                            else if (action === "settings") root.bridge.saveSettings(
                                root.draftMode,
                                root.draftLocalBypass,
                                root.draftIranBypass,
                                root.draftDns,
                                true
                            )
                            else if (action === "add") {
                                const parsedPrio = parseInt(root.draftPriority, 10)
                                const ok = root.bridge.addRule(
                                    "whole_device",
                                    root.draftAction,
                                    root.draftMatcher.trim(),
                                    Number.isInteger(parsedPrio) ? parsedPrio : 100,
                                    true
                                )
                                if (ok) root.draftMatcher = ""
                            } else if (action === "remove") {
                                root.bridge.removeRule(ruleId, true)
                            }
                        }
                    }
                }
            }
        }
    }
}
