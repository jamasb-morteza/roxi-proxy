.pragma library

const MAX_RESPONSE_CHARS = 512 * 1024
const MAX_LEGACY_STATE_BYTES = 4 * 1024 * 1024
const STATUSES = ["create", "already_migrated", "unsupported_needs_review", "conflict"]
const ENGINES = ["native", "openssh", "sing-box", "xray"]
const PROTOCOLS = ["socks5", "http", "https", "ssh", "vless", "vmess", "trojan", "shadowsocks"]
const TRANSPORTS = ["tcp", "websocket", "grpc"]
const SECURITIES = ["none", "tls", "reality"]
const APP_MODES = ["direct", "automatic", "application_proxy", "network_proxy", "whole_device"]
const APP_COMPATS = ["auto", "standard", "electron"]
const RULE_ACTIONS = ["include", "exclude", "block"]
const RULE_MODES = ["global", "include_only"]
const GROUP_KINDS = ["profile_group", "app_group"]
const RULE_KINDS = ["whole_device_policy", "route_rule_settings", "route_rule"]

function isCode(value) {
    return typeof value === "string" && /^[A-Z_]{1,64}$/.test(value)
}

function isHex(value, length) {
    return typeof value === "string" && new RegExp("^[0-9a-f]{" + length + "}$").test(value)
}

function isCount(value) {
    return Number.isSafeInteger(value) && value >= 0 && value <= 100000
}

function isSafeText(value, max) {
    return typeof value === "string" && value.length <= max && !/[\x00-\x1f\x7f-\x9f]/.test(value)
}

function isNullableText(value, max) {
    return value === null || isSafeText(value, max)
}

function isNullableEnum(value, allowed) {
    return value === null || allowed.includes(value)
}

function isAbsolutePath(value) {
    return typeof value === "string" &&
        value.length > 0 &&
        value.length <= 4096 &&
        value.startsWith("/") &&
        !/[\x00-\x1f\x7f-\x9f]/.test(value)
}

function hasExactKeys(obj, keys) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false
    const actual = Object.keys(obj)
    return actual.length === keys.length && keys.every(key => Object.prototype.hasOwnProperty.call(obj, key))
}

function validCounts(counts) {
    return hasExactKeys(counts, ["create", "already_migrated", "unsupported_needs_review", "conflicts"]) &&
        isCount(counts.create) &&
        isCount(counts.already_migrated) &&
        isCount(counts.unsupported_needs_review) &&
        isCount(counts.conflicts)
}

function validWarning(item) {
    return hasExactKeys(item, ["code", "scope", "count", "message"]) &&
        isSafeText(item.code, 128) && item.code.length > 0 &&
        isSafeText(item.scope, 64) && item.scope.length > 0 &&
        Number.isSafeInteger(item.count) && item.count >= 1 && item.count <= 100000 &&
        isSafeText(item.message, 512) && item.message.length > 0
}

function validProfile(item) {
    return hasExactKeys(item, [
        "legacy_id_hash", "profile_id", "label", "engine", "protocol", "host", "port",
        "transport", "security", "has_credential", "vless_encryption", "status", "reason"
    ]) &&
        isHex(item.legacy_id_hash, 16) &&
        isHex(item.profile_id, 32) &&
        isSafeText(item.label, 160) && item.label.length > 0 &&
        isNullableEnum(item.engine, ENGINES) &&
        isNullableEnum(item.protocol, PROTOCOLS) &&
        isNullableText(item.host, 253) &&
        (item.port === null || (Number.isInteger(item.port) && item.port >= 1 && item.port <= 65535)) &&
        isNullableEnum(item.transport, TRANSPORTS) &&
        isNullableEnum(item.security, SECURITIES) &&
        typeof item.has_credential === "boolean" &&
        typeof item.vless_encryption === "boolean" &&
        STATUSES.includes(item.status) &&
        isNullableText(item.reason, 128)
}

function validGroup(item) {
    return hasExactKeys(item, [
        "kind", "group_id", "label", "member_count", "skipped_member_count",
        "policy_profile_id", "policy_mode", "policy_compatibility", "status", "reason"
    ]) &&
        GROUP_KINDS.includes(item.kind) &&
        isHex(item.group_id, 32) &&
        isSafeText(item.label, 160) && item.label.length > 0 &&
        isCount(item.member_count) &&
        isCount(item.skipped_member_count) &&
        (item.policy_profile_id === null || isHex(item.policy_profile_id, 32)) &&
        isNullableEnum(item.policy_mode, APP_MODES) &&
        isNullableEnum(item.policy_compatibility, APP_COMPATS) &&
        STATUSES.includes(item.status) &&
        isNullableText(item.reason, 128)
}

function validApp(item) {
    return hasExactKeys(item, [
        "app_id", "label_override", "group_id", "policy_profile_id",
        "policy_mode", "policy_compatibility", "has_legacy_system_rule", "status", "reason"
    ]) &&
        isSafeText(item.app_id, 512) && item.app_id.length > 0 &&
        isNullableText(item.label_override, 160) &&
        (item.group_id === null || isHex(item.group_id, 32)) &&
        (item.policy_profile_id === null || isHex(item.policy_profile_id, 32)) &&
        isNullableEnum(item.policy_mode, APP_MODES) &&
        isNullableEnum(item.policy_compatibility, APP_COMPATS) &&
        typeof item.has_legacy_system_rule === "boolean" &&
        STATUSES.includes(item.status) &&
        isNullableText(item.reason, 128)
}

function validRule(item) {
    return hasExactKeys(item, [
        "kind", "item_id", "action", "matcher", "mode", "iran_bypass", "profile_id", "status", "reason"
    ]) &&
        RULE_KINDS.includes(item.kind) &&
        isSafeText(item.item_id, 64) && item.item_id.length > 0 &&
        isNullableEnum(item.action, RULE_ACTIONS) &&
        isNullableText(item.matcher, 256) &&
        isNullableEnum(item.mode, RULE_MODES) &&
        (item.iran_bypass === null || typeof item.iran_bypass === "boolean") &&
        (item.profile_id === null || isHex(item.profile_id, 32)) &&
        STATUSES.includes(item.status) &&
        isNullableText(item.reason, 128)
}

function envelope(raw, exitCode, exitStatus) {
    if (exitStatus !== 0 || typeof raw !== "string" || raw.length > MAX_RESPONSE_CHARS) {
        return { error: "MIGRATION_PROCESS_FAILED" }
    }
    let response
    try { response = JSON.parse(raw) } catch (_) { return { error: "INVALID_RESPONSE" } }
    if (!response || response.schema_version !== 1 || typeof response.ok !== "boolean") {
        return { error: "INVALID_RESPONSE" }
    }
    if (exitCode !== 0 || response.ok !== true) {
        const errorCode = response.error?.code
        return { error: isCode(errorCode) ? errorCode : "MIGRATION_REQUEST_FAILED" }
    }
    if (response.error !== null || !Object.prototype.hasOwnProperty.call(response, "data")) {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: response.data, error: "" }
}

function decodePreview(raw, exitCode, exitStatus) {
    const result = envelope(raw, exitCode, exitStatus)
    if (result.error) return result
    const p = result.data
    if (!hasExactKeys(p, [
        "kind", "schema_version", "source_sha256", "source_bytes", "existing_schema_version",
        "profiles", "groups", "apps", "rules", "warnings", "counts", "review_token", "can_apply",
        "writes_performed", "legacy_untouched", "runtime_ready", "execution_authorized",
        "host_network_mutated"
    ])) {
        return { error: "INVALID_RESPONSE" }
    }
    if (p.kind !== "preview" ||
        p.schema_version !== 1 ||
        !isHex(p.source_sha256, 64) ||
        !Number.isSafeInteger(p.source_bytes) || p.source_bytes < 1 || p.source_bytes > MAX_LEGACY_STATE_BYTES ||
        !Number.isInteger(p.existing_schema_version) || p.existing_schema_version < 0 || p.existing_schema_version > 12 ||
        !Array.isArray(p.profiles) || !p.profiles.every(validProfile) ||
        !Array.isArray(p.groups) || !p.groups.every(validGroup) ||
        !Array.isArray(p.apps) || !p.apps.every(validApp) ||
        !Array.isArray(p.rules) || !p.rules.every(validRule) ||
        !Array.isArray(p.warnings) || !p.warnings.every(validWarning) ||
        !validCounts(p.counts) ||
        !isHex(p.review_token, 64) ||
        typeof p.can_apply !== "boolean" ||
        p.can_apply !== (p.counts.conflicts === 0 && p.counts.create > 0) ||
        p.writes_performed !== false ||
        p.legacy_untouched !== true ||
        p.runtime_ready !== false ||
        p.execution_authorized !== false ||
        p.host_network_mutated !== false) {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: p, error: "" }
}

function totalCreated(r) {
    return r.created_profiles +
        r.created_profile_groups +
        r.created_app_groups +
        r.created_apps +
        (r.updated_whole_device_policy ? 1 : 0) +
        (r.updated_route_rule_settings ? 1 : 0) +
        r.created_route_rules
}

function decodeReceipt(raw, exitCode, exitStatus, expectedPreview) {
    const result = envelope(raw, exitCode, exitStatus)
    if (result.error) return result
    const r = result.data
    if (!hasExactKeys(r, [
        "kind", "schema_version", "source_sha256", "review_token", "backup_dir",
        "target_schema_version", "created_profiles", "created_profile_groups",
        "created_app_groups", "created_apps", "updated_whole_device_policy",
        "updated_route_rule_settings", "created_route_rules", "already_migrated",
        "unsupported_needs_review", "warnings", "legacy_untouched", "runtime_ready",
        "execution_authorized", "host_network_mutated"
    ])) {
        return { error: "INVALID_RESPONSE" }
    }
    if (r.kind !== "applied" ||
        r.schema_version !== 1 ||
        !isHex(r.source_sha256, 64) ||
        !isHex(r.review_token, 64) ||
        !(r.backup_dir === null || isAbsolutePath(r.backup_dir)) ||
        !Number.isInteger(r.target_schema_version) || r.target_schema_version < 0 || r.target_schema_version > 12 ||
        !isCount(r.created_profiles) ||
        !isCount(r.created_profile_groups) ||
        !isCount(r.created_app_groups) ||
        !isCount(r.created_apps) ||
        typeof r.updated_whole_device_policy !== "boolean" ||
        typeof r.updated_route_rule_settings !== "boolean" ||
        !isCount(r.created_route_rules) ||
        !isCount(r.already_migrated) ||
        !isCount(r.unsupported_needs_review) ||
        !Array.isArray(r.warnings) || !r.warnings.every(validWarning) ||
        r.legacy_untouched !== true ||
        r.runtime_ready !== false ||
        r.execution_authorized !== false ||
        r.host_network_mutated !== false) {
        return { error: "INVALID_RESPONSE" }
    }
    if (expectedPreview) {
        if (r.source_sha256 !== expectedPreview.source_sha256 ||
            r.review_token !== expectedPreview.review_token) {
            return { error: "INVALID_RESPONSE" }
        }
        if (expectedPreview.can_apply === true) {
            if (!isAbsolutePath(r.backup_dir) || totalCreated(r) !== expectedPreview.counts.create) {
                return { error: "INVALID_RESPONSE" }
            }
        }
    }
    return { data: r, error: "" }
}
