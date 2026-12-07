.pragma library

// Only known operation events and stable error codes, never raw subprocess output.
const events = [
    "INSTALL_CONSENT_ACCEPTED", "discovering", "bundled_payload", "downloading",
    "verifying", "installing", "installed", "starting_service", "enabling_service",
    "service_ready", "INSTALL_RESULT_RECHECK_REQUIRED", "IPC_READINESS_CONFIRMED",
    "IPC_READINESS_UNVERIFIED", "STATUS_RECHECK_COMPLETE", "STATUS_RECHECK_FAILED",
    "MAINTENANCE_CONSENT_ACCEPTED", "MAINTENANCE_RESULT_RECHECK_REQUIRED",
    "MAINTENANCE_CONFIRMED", "MAINTENANCE_UNVERIFIED", "OPERATION_TAKING_LONGER",
    "HISTORY_UNAVAILABLE", "applying_maintenance", "COMMAND_SUCCEEDED",
    "ENGINE_RESULT_RECHECK_REQUIRED", "ENGINE_FILES_CONFIRMED", "ENGINE_FILES_UNVERIFIED"
]
const errors = [
    "RECOVERY_REQUIRED", "INVALID_JOURNAL", "SERVICE_CONFLICT", "ACTIVATION_ROLLED_BACK",
    "ROLLBACK_FAILED", "DOWNGRADE_FORBIDDEN", "SERVICE_COMMAND_FAILED", "SERVICE_NOT_READY",
    "MANAGED_RELEASE_INVALID", "TRUST_NOT_CONFIGURED", "INVALID_POLICY", "CONSENT_REQUIRED",
    "PAYLOAD_UNAVAILABLE", "DOWNLOAD_FAILED", "BOOTSTRAP_BLOCKED", "INSTALL_IO_ERROR",
    "UNSAFE_DIRECTORY", "INSTALL_BUSY", "INSTALL_CONFLICT", "VERSION_CONFLICT",
    "UPGRADE_REQUIRED", "INVALID_PATHS", "ROOT_FORBIDDEN", "CORE_PATH_ERROR", "INPUT_ERROR",
    "SIZE_LIMIT", "INVALID_ENCODING", "BAD_SIGNATURE", "INVALID_MANIFEST", "UNSUPPORTED_MANIFEST",
    "VERSION_MISMATCH", "KEY_MISMATCH", "TARGET_MISMATCH", "INCOMPATIBLE_IPC", "INVALID_ARTIFACT",
    "ARTIFACT_SIZE", "ARTIFACT_HASH", "ARTIFACT_FORMAT", "BOOTSTRAP_PROCESS_FAILED", "INVALID_RESPONSE",
    "BOOTSTRAP_FAILED", "BOOTSTRAP_UNAVAILABLE", "BOOTSTRAP_TIMEOUT", "INVALID_BOOTSTRAP_PATH",
    "INSTALL_FAILED", "MAINTENANCE_PROCESS_FAILED", "MAINTENANCE_FAILED"
]

function append(entries, severity, code) {
    if (!["info", "success", "warning", "error"].includes(severity)) return entries
    if (!events.includes(code) && !errors.includes(code)) {
        if (severity !== "error") return entries
        code = "UNRECOGNIZED_ERROR"
    }
    return entries.concat([{time: new Date().toISOString(), severity: severity, code: code}]).slice(-128)
}

function validHistoryError(code) { return typeof code === "string" && (errors.includes(code) || code === "UNRECOGNIZED_ERROR") }
