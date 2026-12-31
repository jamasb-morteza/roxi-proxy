.pragma library
const MAX_PAYLOAD_BYTES = 24 * 1024
const MAX_RESPONSE_CHARS = 64 * 1024
const ENGINES = ["native", "openssh", "sing-box", "xray"]
const PROTOCOLS = ["socks5", "http", "https", "ssh", "vless", "vmess", "trojan", "shadowsocks"]
const TRANSPORTS = ["tcp", "websocket", "grpc"]
const SECURITIES = ["none", "tls", "reality"]
const CIPHERS = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"]
const FINGERPRINTS = ["chrome", "firefox", "safari"]

function enginesForProtocol(protocol) {
    if (["socks5", "http", "https"].includes(protocol)) return ["native"]
    if (protocol === "ssh") return ["openssh"]
    if (["vless", "vmess", "trojan", "shadowsocks"].includes(protocol)) return ["sing-box", "xray"]
    return []
}

function transportsForProtocol(protocol) {
    if (["vless", "vmess", "trojan"].includes(protocol)) return ["tcp", "websocket", "grpc"]
    return ["tcp"]
}

function securitiesFor(protocol, transport) {
    if (["socks5", "http", "ssh", "shadowsocks"].includes(protocol)) return ["none"]
    if (protocol === "https") return ["tls"]
    if (protocol === "vless") return transport === "tcp" ? ["tls", "reality", "none"] : ["tls", "none"]
    if (["vmess", "trojan"].includes(protocol)) return ["tls", "none"]
    return ["none"]
}

function defaultPortFor(protocol) {
    switch (protocol) {
    case "socks5": return 1080
    case "http": return 8080
    case "ssh": return 22
    case "shadowsocks": return 8388
    default: return 443
    }
}

function utf8Length(value) {
    if (typeof value !== "string") return -1
    try { return encodeURIComponent(value).replace(/%[0-9A-F]{2}/gi, "x").length } catch (_) { return -1 }
}

function normalizeSshHostKey(raw) {
    const trimmed = String(raw ?? "").trim()
    if (!trimmed || trimmed.startsWith("#")) return ""
    const parts = trimmed.split(/\s+/)
    if (parts.length >= 2 && (parts[0] === "ssh-ed25519" || parts[0] === "ssh-rsa")) {
        return parts[0] + " " + parts[1]
    }
    if (parts.length >= 3 && (parts[1] === "ssh-ed25519" || parts[1] === "ssh-rsa")) {
        return parts[1] + " " + parts[2]
    }
    return trimmed
}

function code(value) { return typeof value === "string" && /^[A-Z_]{1,64}$/.test(value) }
function text(value, max) { return typeof value === "string" && value.length > 0 && value.length <= max && !/[\x00-\x1f\x7f-\x9f]/.test(value) }

function buildPayload(form) {
    if (!form || typeof form !== "object") return { payload: "", error: "INVALID_MANUAL_INPUT" }
    const label = String(form.label ?? "").trim()
    const protocol = String(form.protocol ?? "")
    const engine = String(form.engine ?? "")
    const host = String(form.host ?? "").trim()
    const portText = String(form.port ?? "").trim()
    if (!label || label.length > 160) return { payload: "", error: "INVALID_LABEL" }
    if (!PROTOCOLS.includes(protocol)) return { payload: "", error: "INVALID_PROTOCOL" }
    if (!enginesForProtocol(protocol).includes(engine)) return { payload: "", error: "INVALID_ENGINE" }
    if (!host || host.length > 253) return { payload: "", error: "INVALID_HOST" }
    if (!/^[0-9]{1,5}$/.test(portText)) return { payload: "", error: "INVALID_PORT" }
    const port = Number(portText)
    if (!Number.isInteger(port) || port < 1 || port > 65535) return { payload: "", error: "INVALID_PORT" }

    const transportKind = String(form.transport ?? "tcp")
    if (!transportsForProtocol(protocol).includes(transportKind)) return { payload: "", error: "INVALID_TRANSPORT" }
    let transport = { kind: "tcp" }
    if (transportKind === "websocket") {
        const wsPath = String(form.wsPath ?? "/").trim() || "/"
        const wsHost = String(form.wsHost ?? "").trim()
        transport = { kind: "websocket", path: wsPath }
        if (wsHost) transport.host = wsHost
    } else if (transportKind === "grpc") {
        const serviceName = String(form.grpcServiceName ?? "").trim()
        if (!serviceName) return { payload: "", error: "INVALID_GRPC_SERVICE" }
        transport = { kind: "grpc", service_name: serviceName }
    }

    const securityKind = String(form.security ?? securitiesFor(protocol, transportKind)[0])
    if (!securitiesFor(protocol, transportKind).includes(securityKind)) return { payload: "", error: "INVALID_SECURITY" }
    let security = { kind: "none" }
    if (securityKind === "tls") {
        const sni = String(form.serverName ?? "").trim() || host
        security = { kind: "tls", server_name: sni }
        if (engine === "sing-box" || engine === "xray") {
            const alpnMode = String(form.alpn ?? "")
            if (alpnMode === "h2") security.alpn = ["h2"]
            else if (alpnMode === "http/1.1") security.alpn = ["http/1.1"]
            else if (alpnMode === "h2,http/1.1") security.alpn = ["h2", "http/1.1"]
            const fp = String(form.fingerprint ?? "")
            if (fp) {
                if (!FINGERPRINTS.includes(fp)) return { payload: "", error: "INVALID_SECURITY" }
                security.fingerprint = fp
            }
        }
    } else if (securityKind === "reality") {
        const sni = String(form.serverName ?? "").trim()
        const pbk = String(form.realityPublicKey ?? "").trim()
        const sid = String(form.realityShortId ?? "").trim()
        const fp = String(form.fingerprint ?? "chrome") || "chrome"
        if (!sni || !pbk || !FINGERPRINTS.includes(fp)) return { payload: "", error: "INVALID_REALITY" }
        security = {
            kind: "reality",
            server_name: sni,
            public_key: pbk,
            short_id: sid,
            fingerprint: fp
        }
    }

    let auth = { kind: "none" }
    if (engine === "native") {
        if (form.useAuth === true) {
            const username = String(form.username ?? "")
            const password = String(form.password ?? "")
            if (!username || !password) return { payload: "", error: "INVALID_CREDENTIALS" }
            auth = { kind: "password", username: username, password: password }
        }
    } else if (engine === "openssh") {
        const username = String(form.sshUsername ?? "").trim()
        const hostKey = normalizeSshHostKey(form.sshHostKey)
        const sshMode = String(form.sshAuthMode ?? "private_key")
        if (!username || !hostKey) return { payload: "", error: "INVALID_SSH" }
        let authentication
        if (sshMode === "agent") {
            const socket = String(form.sshAgentSocket ?? "").trim()
            const identity = String(form.sshAgentIdentity ?? "").trim()
            if (!socket || !identity) return { payload: "", error: "INVALID_SSH" }
            authentication = { kind: "agent", socket: socket, identity: identity }
        } else if (sshMode === "password") {
            const password = String(form.password ?? "")
            if (!password) return { payload: "", error: "INVALID_CREDENTIALS" }
            authentication = { kind: "password", password: password }
        } else {
            const keyPath = String(form.sshPrivateKeyPath ?? "").trim()
            if (!keyPath) return { payload: "", error: "INVALID_SSH" }
            authentication = { kind: "private_key", path: keyPath }
        }
        auth = { kind: "ssh", username: username, host_key: hostKey, authentication: authentication }
    } else if (protocol === "vless") {
        const uuid = String(form.uuid ?? "").trim()
        if (!uuid) return { payload: "", error: "INVALID_CREDENTIALS" }
        auth = { kind: "vless", uuid: uuid }
        const flow = String(form.vlessFlow ?? "")
        if (flow === "vision") auth.flow = "vision"
        const enc = String(form.vlessEncryption ?? "").trim()
        if (enc && enc !== "none") {
            if (engine !== "xray") return { payload: "", error: "INVALID_VLESS_ENCRYPTION" }
            auth.encryption = enc
        }
    } else if (protocol === "vmess") {
        const uuid = String(form.uuid ?? "").trim()
        if (!uuid) return { payload: "", error: "INVALID_CREDENTIALS" }
        auth = { kind: "vmess", uuid: uuid }
    } else if (protocol === "trojan") {
        const password = String(form.password ?? "")
        if (!password) return { payload: "", error: "INVALID_CREDENTIALS" }
        auth = { kind: "trojan", password: password }
    } else if (protocol === "shadowsocks") {
        const method = String(form.ssMethod ?? "aes-256-gcm")
        const password = String(form.password ?? "")
        if (!CIPHERS.includes(method) || !password) return { payload: "", error: "INVALID_CREDENTIALS" }
        auth = { kind: "shadowsocks", method: method, password: password }
    }

    const payload = JSON.stringify({
        schema_version: 1,
        label: label,
        engine: engine,
        protocol: protocol,
        host: host,
        port: port,
        transport: transport,
        security: security,
        auth: auth
    })
    const size = utf8Length(payload)
    if (size < 1 || size > MAX_PAYLOAD_BYTES) return { payload: "", error: "PAYLOAD_TOO_LARGE" }
    return { payload: payload, error: "" }
}

function validSpec(spec) {
    return !!spec && Object.keys(spec).length === 7 &&
        text(spec.label, 160) &&
        ENGINES.includes(spec.engine) &&
        PROTOCOLS.includes(spec.protocol) &&
        text(spec.host, 253) &&
        Number.isInteger(spec.port) && spec.port >= 1 && spec.port <= 65535 &&
        TRANSPORTS.includes(spec.transport) &&
        SECURITIES.includes(spec.security)
}

function envelope(raw, exitCode, exitStatus) {
    if (exitStatus !== 0 || typeof raw !== "string" || raw.length > MAX_RESPONSE_CHARS) {
        return { error: "MANUAL_PROCESS_FAILED" }
    }
    let response
    try { response = JSON.parse(raw) } catch (_) { return { error: "INVALID_RESPONSE" } }
    if (!response || response.schema_version !== 1 || typeof response.ok !== "boolean") {
        return { error: "INVALID_RESPONSE" }
    }
    if (exitCode !== 0 || response.ok !== true) {
        const errorCode = response.error?.code
        return { error: code(errorCode) ? errorCode : "MANUAL_REQUEST_FAILED" }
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
    if (!p || Object.keys(p).length !== 9 || p.schema_version !== 1 ||
        p.writes_performed !== false || p.runtime_ready !== false ||
        !validSpec(p.spec) ||
        typeof p.has_credential !== "boolean" ||
        typeof p.vless_encryption !== "boolean" ||
        !Number.isSafeInteger(p.existing_profiles) || p.existing_profiles < 0 ||
        !Number.isSafeInteger(p.similar_existing) || p.similar_existing < 0 ||
        typeof p.review_token !== "string" || !/^[0-9a-f]{64}$/.test(p.review_token)) {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: p, error: "" }
}

function decodeReceipt(raw, exitCode, exitStatus, preview) {
    const result = envelope(raw, exitCode, exitStatus)
    if (result.error) return result
    const r = result.data
    if (!r || Object.keys(r).length !== 3 || r.schema_version !== 1 || r.runtime_ready !== false) {
        return { error: "INVALID_RESPONSE" }
    }
    const profile = r.profile
    if (!profile || Object.keys(profile).length !== 5 ||
        typeof profile.id !== "string" || !/^[0-9a-f]{32}$/.test(profile.id) ||
        profile.revision !== 1 ||
        !validSpec(profile.spec) ||
        typeof profile.has_credential !== "boolean" ||
        profile.runtime_ready !== false) {
        return { error: "INVALID_RESPONSE" }
    }
    if (preview && (profile.has_credential !== preview.has_credential ||
        profile.spec.label !== preview.spec.label ||
        profile.spec.engine !== preview.spec.engine ||
        profile.spec.protocol !== preview.spec.protocol ||
        profile.spec.host !== preview.spec.host ||
        profile.spec.port !== preview.spec.port)) {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: r, error: "" }
}

function decodeHostKeyDiscovery(raw, exitCode, exitStatus) {
    const result = envelope(raw, exitCode, exitStatus)
    if (result.error) return result
    const d = result.data
    if (!d || d.schema_version !== 1 || d.read_only !== true ||
        (d.algorithm !== "ssh-ed25519" && d.algorithm !== "ssh-rsa") ||
        typeof d.host_key !== "string" || !d.host_key.startsWith(d.algorithm + " ") ||
        typeof d.fingerprint_sha256 !== "string" || !d.fingerprint_sha256.startsWith("SHA256:") ||
        typeof d.already_known !== "boolean") {
        return { error: "INVALID_RESPONSE" }
    }
    return { data: d, error: "" }
}
