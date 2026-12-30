import QtQuick
import QtQuick.Window
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/LegacyMigration.js" as DTO
import "native/actions/MigrateLegacy.js" as Action

ShellRoot {
    id: root
    property int step: 0
    property string legacyDir: Quickshell.env("ROXI_TEST_LEGACY_DIR") ?? ""
    property string missingDir: Quickshell.env("ROXI_TEST_MISSING_DIR") ?? ""
    property string socksSecret: Quickshell.env("ROXI_TEST_SOCKS_SECRET") ?? ""
    property string mlkemKey: Quickshell.env("ROXI_TEST_MLKEM") ?? ""
    property string subUrl: Quickshell.env("ROXI_TEST_SUB_URL") ?? ""
    property string vlessUuid: "f7af8e27-47c3-4f89-847b-9ecfaeb2a462"

    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    function require(condition, message) { if (!condition) throw new Error(message) }

    H.ProfileInventoryBridge { id: profiles; allowed: false }
    H.GroupInventoryBridge { id: groups; allowed: false }
    H.LegacyMigrationBridge {
        id: migration
        allowed: true
        onCompleted: {
            try {
                if (root.step === 0) {
                    require(operation === "preview" && !preview && error === "PROFILE_NOT_FOUND", "missing legacy dir error: " + error)
                    root.step = 1
                    Qt.callLater(() => {
                        panel.legacyDir = root.legacyDir
                        if (!panel.previewMigration()) root.fail("valid preview launch")
                        if (panel.previewMigration()) root.fail("overlap preview must be refused")
                    })
                } else if (root.step === 1) {
                    require(operation === "preview" && !!preview && error === "", "valid preview succeeded: " + error)
                    require(preview.kind === "preview" && preview.schema_version === 1, "preview kind/schema")
                    require(preview.writes_performed === false && preview.legacy_untouched === true, "read-only flags")
                    require(preview.runtime_ready === false && preview.execution_authorized === false && preview.host_network_mutated === false, "safety flags")
                    require(preview.can_apply === true && preview.counts.conflicts === 0, "can_apply flags")
                    require(preview.counts.create === 9 && preview.counts.unsupported_needs_review === 2, "preview counts: " + JSON.stringify(preview.counts))
                    require(preview.profiles.length === 4 && preview.groups.length === 2 && preview.apps.length === 1 && preview.rules.length === 4, "preview item lengths")
                    require(preview.profiles.some(p => p.label === "<img src=x>"), "plain label preserved")
                    require(preview.profiles.some(p => p.label === "✅ حجم 30.0 GB | 93 روز"), "mixed Persian label preserved")
                    require(panel.detailsExpanded === false, "details collapsed by default")
                    const notes = panel.friendlyNotes(preview).join("\n")
                    require(notes.length > 0, "friendly notes populated")
                    for (const rawCode of [
                        "ssh_missing_pinned_host_key",
                        "unsupported_transport",
                        "legacy_subscription_urls_not_migrated",
                        "referenced_profile_not_migrated",
                        "group_member_not_migrated"
                    ]) {
                        require(!notes.includes(rawCode), "raw warning code leaked in summary: " + rawCode)
                    }
                    require(!panel.friendlyReason("unsupported_transport").includes("unsupported_transport"), "friendlyReason translated")
                    require(panel.isolateLabel("abc").startsWith("\u2068") && panel.isolateLabel("abc").endsWith("\u2069"), "bidi isolation helper")
                    const rawPreview = JSON.stringify(preview)
                    require(!rawPreview.includes(root.socksSecret), "preview leaked socks password")
                    require(!rawPreview.includes(root.mlkemKey), "preview leaked mlkem key")
                    require(!rawPreview.includes(root.vlessUuid), "preview leaked uuid")
                    require(!rawPreview.includes(root.subUrl), "preview leaked subscription url")

                    // Forged DTO rejection checks.
                    const forgedWrite = JSON.parse(rawPreview)
                    forgedWrite.writes_performed = true
                    require(DTO.decodePreview(JSON.stringify({ schema_version: 1, ok: true, data: forgedWrite, error: null }), 0, 0).error === "INVALID_RESPONSE", "forged writes_performed rejected")
                    const forgedExtra = JSON.parse(rawPreview)
                    forgedExtra.password = "leaked"
                    require(DTO.decodePreview(JSON.stringify({ schema_version: 1, ok: true, data: forgedExtra, error: null }), 0, 0).error === "INVALID_RESPONSE", "forged extra field rejected")

                    // Action path safety check.
                    require(Action.command("/home/u", "preview", "/tmp/../etc", null, false).length === 0, "parent dir traversal rejected")
                    require(Action.command("/home/u", "apply", root.legacyDir, preview.review_token, false).length === 0, "apply without consent rejected")

                    // Consent gate in view.
                    require(!panel.applyMigration(), "view consent gate enforced")

                    root.step = 2
                    layoutTimer.start()
                } else if (root.step === 2) {
                    require(operation === "apply" && !!receipt && error === "" && notice === "committed", "apply receipt: " + error)
                    require(receipt.target_schema_version === 12, "target schema v12")
                    require(receipt.created_profiles === 2, "created profiles")
                    require(receipt.created_profile_groups === 1, "created profile groups")
                    require(receipt.created_app_groups === 1, "created app groups")
                    require(receipt.created_apps === 1, "created apps")
                    require(receipt.updated_whole_device_policy === true, "whole device updated")
                    require(receipt.updated_route_rule_settings === true, "route settings updated")
                    require(receipt.created_route_rules === 2, "created route rules")
                    require(receipt.legacy_untouched === true && receipt.runtime_ready === false && receipt.execution_authorized === false && receipt.host_network_mutated === false, "receipt safety flags")
                    require(typeof receipt.backup_dir === "string" && receipt.backup_dir.startsWith("/"), "backup_dir populated")
                    const rawReceipt = JSON.stringify(receipt)
                    require(!rawReceipt.includes(root.socksSecret) && !rawReceipt.includes(root.mlkemKey) && !rawReceipt.includes(root.vlessUuid) && !rawReceipt.includes(root.subUrl), "receipt leaked secrets")

                    // Forged receipt check.
                    const forgedReceipt = JSON.parse(rawReceipt)
                    forgedReceipt.runtime_ready = true
                    require(DTO.decodeReceipt(JSON.stringify({ schema_version: 1, ok: true, data: forgedReceipt, error: null }), 0, 0, null).error === "INVALID_RESPONSE", "forged receipt rejected")

                    // Re-preview to verify idempotency.
                    root.step = 3
                    Qt.callLater(() => {
                        if (!panel.previewMigration()) root.fail("re-preview launch")
                    })
                } else {
                    require(operation === "preview" && !!preview && error === "", "re-preview ok")
                    require(preview.counts.create === 0 && preview.counts.conflicts === 0 && preview.counts.already_migrated === 9, "idempotent counts: " + JSON.stringify(preview.counts))
                    require(preview.counts.unsupported_needs_review === 2 && preview.can_apply === false, "re-preview cannot re-apply")
                    allowed = false
                    require(!canApply && !preview && !receipt, "permission withdrawal clears state")
                    console.log("ROXI_PASS actual QML legacy migration preview, apply, redaction, and idempotency lifecycle")
                    Qt.quit()
                }
            } catch (err) {
                root.fail(err.message)
            }
        }
    }

    Timer {
        id: layoutTimer
        interval: 150
        onTriggered: {
            try {
                require(panel.implicitHeight > 0 && panel.implicitHeight < 450, "compact preview height: " + panel.implicitHeight)
                panel.confirmed = true
                if (!panel.applyMigration()) root.fail("consented apply launch")
            } catch (err) {
                root.fail(err.message)
            }
        }
    }

    Window {
        visible: true
        width: 480
        height: 700
        V.LegacyMigration {
            id: panel
            width: 460
            bridge: migration
            profileBridge: profiles
            groupBridge: groups
            collapsible: false
            expanded: true
        }
    }

    Component.onCompleted: Qt.callLater(() => {
        panel.legacyDir = root.missingDir
        if (!panel.previewMigration()) root.fail("missing preview launch")
    })

    Timer { interval: 30000; running: true; onTriggered: root.fail("deadline") }
}
