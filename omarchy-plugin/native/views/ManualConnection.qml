import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/ManualConnection.js" as DTO

ColumnLayout {
    id: root
    required property var bridge
    required property var profileBridge
    property bool expanded: false
    property bool collapsible: true
    property bool confirmed: false
    property bool resettingInput: false
    property bool waitingForProfileRefresh: false

    // Form state
    property string labelText: ""
    property string protocol: "socks5"
    property string engine: "native"
    property string hostText: ""
    property string portText: "1080"
    property bool useAuth: false
    property string usernameText: ""
    property string passwordText: ""
    property string uuidText: ""
    property string vlessFlow: ""
    property string vlessEncryptionText: ""
    property string ssMethod: "aes-256-gcm"
    property string sshUsernameText: ""
    property string sshHostKeyText: ""
    property string sshAuthMode: "private_key"
    property string sshPrivateKeyPathText: ""
    property string sshAgentSocketText: ""
    property string sshAgentIdentityText: ""
    property bool sshAdvancedOpen: false
    property bool sshPubKeyAutoHint: false
    property string transport: "tcp"
    property string wsPathText: "/"
    property string wsHostText: ""
    property string grpcServiceNameText: ""
    property string security: "none"
    property string serverNameText: ""
    property string alpnMode: ""
    property string fingerprint: ""
    property string realityPublicKeyText: ""
    property string realityShortIdText: ""

    readonly property color ink: Commons.Color.popups.text
    readonly property color accent: ink.r + ink.g + ink.b > 1.5 ? "#8bd5b5" : "#16694b"
    readonly property color danger: ink.r + ink.g + ink.b > 1.5 ? "#f4a6a6" : "#ad3030"
    readonly property var availableEngines: DTO.enginesForProtocol(protocol)
    readonly property var availableTransports: DTO.transportsForProtocol(protocol)
    readonly property var availableSecurities: DTO.securitiesFor(protocol, transport)
    readonly property bool isExternal: engine === "sing-box" || engine === "xray"
    readonly property bool isNative: engine === "native"
    readonly property bool isSsh: engine === "openssh"

    Commons.Translations { id: strings; directory: Qt.resolvedUrl("../../i18n") }

    component Field: Ui.TextField {
        foreground: root.ink
        leftPadding: Commons.Style.space(10)
        rightPadding: Commons.Style.space(10)
        topPadding: Commons.Style.space(7)
        bottomPadding: Commons.Style.space(7)
        background: Rectangle {
            color: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, parent.activeFocus ? 0.08 : 0.05)
            border.width: parent.activeFocus ? 1.5 : 0
            border.color: root.accent
            radius: Commons.Style.space(8)
        }
    }

    component SecretField: Field {
        password: true
        font.letterSpacing: !revealed && text.length > 0 ? Math.round(Commons.Style.font.body * 0.25) : 0
    }

    component Choice: ColumnLayout {
        id: pick
        property string label: ""
        property string value: ""
        property var options: []
        signal changed(string value)
        Layout.fillWidth: true
        spacing: Commons.Style.space(4)
        Text {
            visible: pick.label.length > 0
            text: pick.label
            textFormat: Text.PlainText
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.caption
            font.bold: true
            color: root.ink
            opacity: 0.65
            Layout.fillWidth: true
            horizontalAlignment: LayoutMirroring.enabled ? Text.AlignRight : Text.AlignLeft
        }
        ThemedComboBox {
            Layout.fillWidth: true
            foreground: root.ink
            model: pick.options
            textRole: "label"
            valueRole: "value"
            enabled: pick.enabled
            currentIndex: {
                const idx = pick.options.findIndex(o => String(o && typeof o === "object" ? o.value : o) === String(pick.value))
                return idx >= 0 ? idx : (pick.options.length ? 0 : -1)
            }
            onActivated: function(index) {
                if (index < 0 || index >= pick.options.length) return
                const opt = pick.options[index]
                const next = String(opt && typeof opt === "object" ? opt.value : opt)
                pick.changed(next)
            }
        }
    }

    function invalidateForm() {
        confirmed = false
        if (!resettingInput) bridge.invalidate()
    }

    function selectProtocol(nextProtocol) {
        if (protocol === nextProtocol) return
        const prevDefault = String(DTO.defaultPortFor(protocol))
        protocol = nextProtocol
        const engines = DTO.enginesForProtocol(nextProtocol)
        if (!engines.includes(engine)) engine = engines[0] || "native"
        const transports = DTO.transportsForProtocol(nextProtocol)
        if (!transports.includes(transport)) transport = transports[0] || "tcp"
        const securities = DTO.securitiesFor(nextProtocol, transport)
        if (!securities.includes(security)) security = securities[0] || "none"
        if (!portText || portText === prevDefault) {
            portText = String(DTO.defaultPortFor(nextProtocol))
        }
        if (security === "reality" && !fingerprint) fingerprint = "chrome"
        invalidateForm()
    }

    function selectTransport(nextTransport) {
        if (transport === nextTransport) return
        transport = nextTransport
        const securities = DTO.securitiesFor(protocol, nextTransport)
        if (!securities.includes(security)) security = securities[0] || "none"
        invalidateForm()
    }

    function selectSecurity(nextSecurity) {
        if (security === nextSecurity) return
        security = nextSecurity
        if (nextSecurity === "reality" && !fingerprint) fingerprint = "chrome"
        invalidateForm()
    }

    function currentForm() {
        return {
            label: labelText,
            protocol: protocol,
            engine: engine,
            host: hostText,
            port: portText,
            useAuth: useAuth,
            username: usernameText,
            password: passwordText,
            uuid: uuidText,
            vlessFlow: vlessFlow,
            vlessEncryption: vlessEncryptionText,
            ssMethod: ssMethod,
            sshUsername: sshUsernameText,
            sshHostKey: sshHostKeyText,
            sshAuthMode: sshAuthMode,
            sshPrivateKeyPath: sshPrivateKeyPathText,
            sshAgentSocket: sshAgentSocketText,
            sshAgentIdentity: sshAgentIdentityText,
            transport: transport,
            wsPath: wsPathText,
            wsHost: wsHostText,
            grpcServiceName: grpcServiceNameText,
            security: security,
            serverName: serverNameText,
            alpn: alpnMode,
            fingerprint: fingerprint,
            realityPublicKey: realityPublicKeyText,
            realityShortId: realityShortIdText
        }
    }

    function clearSensitiveFields() {
        resettingInput = true
        passwordText = ""
        uuidText = ""
        vlessEncryptionText = ""
        realityPublicKeyText = ""
        realityShortIdText = ""
        sshPrivateKeyPathText = ""
        sshAgentSocketText = ""
        sshAgentIdentityText = ""
        sshHostKeyText = ""
        confirmed = false
        resettingInput = false
    }

    function resetForm() {
        resettingInput = true
        labelText = ""
        hostText = ""
        portText = String(DTO.defaultPortFor(protocol))
        useAuth = false
        usernameText = ""
        sshUsernameText = ""
        wsPathText = "/"
        wsHostText = ""
        grpcServiceNameText = ""
        serverNameText = ""
        alpnMode = ""
        fingerprint = security === "reality" ? "chrome" : ""
        vlessFlow = ""
        resettingInput = false
        clearSensitiveFields()
    }

    function previewConnection() {
        confirmed = false
        return bridge.previewConnection(currentForm())
    }

    function createConnection() {
        const accepted = bridge.createConnection(currentForm(), confirmed)
        if (accepted) confirmed = false
        return accepted
    }

    function errorText(code) {
        switch (code) {
        case "INVALID_LABEL": return strings.t("manualConnection.invalidLabel")
        case "INVALID_HOST": return strings.t("manualConnection.invalidHost")
        case "INVALID_PORT": return strings.t("manualConnection.invalidPort")
        case "INVALID_CREDENTIALS": return strings.t("manualConnection.invalidCredentials")
        case "INVALID_SSH": return strings.t("manualConnection.invalidSsh")
        case "SSH_DISCOVER_FAILED":
        case "PROXY_CONNECT_FAILED": return strings.t("manualConnection.sshDiscoverFailed")
        case "SSH_PICKER_FAILED": return strings.t("manualConnection.sshPickerFailed")
        case "INVALID_GRPC_SERVICE": return strings.t("manualConnection.invalidGrpc")
        case "INVALID_REALITY": return strings.t("manualConnection.invalidReality")
        case "INVALID_VLESS_ENCRYPTION": return strings.t("manualConnection.invalidVlessEncryption")
        case "PAYLOAD_TOO_LARGE": return strings.t("manualConnection.payloadTooLarge")
        case "INVALID_PROFILE": return strings.t("manualConnection.invalidProfile")
        case "UNSUPPORTED_PROVIDER":
        case "UNSUPPORTED_OPERATION": return strings.t("manualConnection.unsupportedProvider")
        case "PROFILE_CONFLICT": return strings.t("manualConnection.staleReview")
        case "CONSENT_REQUIRED": return strings.t("manualConnection.consentRequired")
        case "PROFILE_REFRESH_FAILED": return strings.t("manualConnection.profileRefreshFailed")
        case "PROVIDER_STORAGE_BUSY": return strings.t("manualConnection.storageBusy")
        case "PROVIDER_STORAGE_CAPACITY": return strings.t("manualConnection.storageCapacity")
        case "PROVIDER_STORAGE_ERROR": return strings.t("manualConnection.storageFailed")
        case "PROVIDER_SCHEMA_UNSUPPORTED": return strings.t("manualConnection.schemaUnsupported")
        case "MANUAL_TIMEOUT": return strings.t("manualConnection.timeout")
        default: return strings.t("manualConnection.failed").arg(code)
        }
    }

    Ui.Button {
        Layout.fillWidth: true
        visible: root.collapsible
        foreground: root.ink
        bordered: false
        background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
        text: root.expanded ? strings.t("manualConnection.hide") : strings.t("manualConnection.open")
        enabled: !root.bridge.busy
        onClicked: {
            root.expanded = !root.expanded
            if (!root.expanded) {
                root.bridge.invalidate()
                root.clearSensitiveFields()
            }
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: root.expanded
        spacing: 8

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            textFormat: Text.PlainText
            color: root.ink
            wrapMode: Text.Wrap
            opacity: 0.8
            text: strings.t("manualConnection.help")
        }

        Field {
            id: labelInput
            Layout.fillWidth: true
            foreground: root.ink
            placeholderText: strings.t("manualConnection.labelPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 160
            text: root.labelText
            onTextChanged: {
                if (root.labelText !== text) root.labelText = text
                root.invalidateForm()
            }
        }

        Choice {
            Layout.fillWidth: true
            label: strings.t("manualConnection.protocol")
            value: root.protocol
            enabled: !root.bridge.busy
            options: [
                { value: "socks5", label: "SOCKS5 (Native)" },
                { value: "http", label: "HTTP (Native)" },
                { value: "https", label: "HTTPS (Native)" },
                { value: "ssh", label: "SSH (OpenSSH)" },
                { value: "vless", label: "VLESS" },
                { value: "vmess", label: "VMess" },
                { value: "trojan", label: "Trojan" },
                { value: "shadowsocks", label: "Shadowsocks" }
            ]
            onChanged: function(selected) { root.selectProtocol(selected) }
        }

        Choice {
            Layout.fillWidth: true
            visible: root.availableEngines.length > 1
            label: strings.t("manualConnection.engine")
            value: root.engine
            enabled: !root.bridge.busy
            options: root.availableEngines.map(function(item) {
                return { value: item, label: item === "sing-box" ? "sing-box" : "Xray Core" }
            })
            onChanged: function(selected) {
                if (root.engine !== selected) {
                    root.engine = selected
                    root.invalidateForm()
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            Field {
                id: hostInput
                Layout.fillWidth: true
                foreground: root.ink
                placeholderText: strings.t("manualConnection.hostPlaceholder")
                readOnly: root.bridge.busy
                maximumLength: 253
                text: root.hostText
                onTextChanged: {
                    if (root.hostText !== text) {
                        root.hostText = text
                        if (!root.resettingInput && root.bridge.discoveredHostKey) {
                            root.sshHostKeyText = ""
                            root.bridge.discoveredHostKey = null
                        }
                    }
                    root.invalidateForm()
                }
            }
            Field {
                id: portInput
                Layout.preferredWidth: 96
                foreground: root.ink
                placeholderText: strings.t("manualConnection.portPlaceholder")
                readOnly: root.bridge.busy
                maximumLength: 5
                text: root.portText
                onTextChanged: {
                    if (root.portText !== text) {
                        root.portText = text
                        if (!root.resettingInput && root.bridge.discoveredHostKey) {
                            root.sshHostKeyText = ""
                            root.bridge.discoveredHostKey = null
                        }
                    }
                    root.invalidateForm()
                }
            }
        }

        // Native authentication (SOCKS5 / HTTP / HTTPS)
        ThemedCheckBox {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.isNative
            enabled: !root.bridge.busy
            text: strings.t("manualConnection.useAuth")
            checked: root.useAuth
            onClicked: {
                root.useAuth = checked
                root.invalidateForm()
            }
        }
        Field {
            Layout.fillWidth: true
            visible: root.isNative && root.useAuth
            foreground: root.ink
            placeholderText: strings.t("manualConnection.usernamePlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 255
            text: root.usernameText
            onTextChanged: {
                if (root.usernameText !== text) root.usernameText = text
                root.invalidateForm()
            }
        }
        SecretField {
            Layout.fillWidth: true
            visible: (root.isNative && root.useAuth) || root.protocol === "trojan" || root.protocol === "shadowsocks"
            placeholderText: strings.t("manualConnection.passwordPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 1024
            text: root.passwordText
            onTextChanged: {
                if (root.passwordText !== text) root.passwordText = text
                root.invalidateForm()
            }
        }

        // Shadowsocks cipher
        Choice {
            Layout.fillWidth: true
            visible: root.protocol === "shadowsocks"
            label: strings.t("manualConnection.cipher")
            value: root.ssMethod
            enabled: !root.bridge.busy
            options: [
                { value: "aes-256-gcm", label: "aes-256-gcm" },
                { value: "aes-128-gcm", label: "aes-128-gcm" },
                { value: "chacha20-ietf-poly1305", label: "chacha20-ietf-poly1305" }
            ]
            onChanged: function(selected) {
                if (root.ssMethod !== selected) {
                    root.ssMethod = selected
                    root.invalidateForm()
                }
            }
        }

        // VLESS / VMess UUID and VLESS options
        SecretField {
            Layout.fillWidth: true
            visible: root.protocol === "vless" || root.protocol === "vmess"
            placeholderText: strings.t("manualConnection.uuidPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 64
            text: root.uuidText
            onTextChanged: {
                if (root.uuidText !== text) root.uuidText = text
                root.invalidateForm()
            }
        }
        Choice {
            Layout.fillWidth: true
            visible: root.protocol === "vless"
            label: strings.t("manualConnection.vlessFlow")
            value: root.vlessFlow
            enabled: !root.bridge.busy
            options: [
                { value: "", label: strings.t("manualConnection.none") },
                { value: "vision", label: "xtls-rprx-vision" }
            ]
            onChanged: function(selected) {
                if (root.vlessFlow !== selected) {
                    root.vlessFlow = selected
                    root.invalidateForm()
                }
            }
        }
        SecretField {
            Layout.fillWidth: true
            visible: root.protocol === "vless" && root.engine === "xray"
            placeholderText: strings.t("manualConnection.vlessEncryptionPlaceholder")
            readOnly: root.bridge.busy
            text: root.vlessEncryptionText
            onTextChanged: {
                if (root.vlessEncryptionText !== text) root.vlessEncryptionText = text
                root.invalidateForm()
            }
        }

        // OpenSSH fields (non-technical-first: server key is discovered automatically)
        Field {
            Layout.fillWidth: true
            visible: root.isSsh
            foreground: root.ink
            placeholderText: strings.t("manualConnection.sshUsernamePlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 64
            text: root.sshUsernameText
            onTextChanged: {
                if (root.sshUsernameText !== text) root.sshUsernameText = text
                root.invalidateForm()
            }
        }
        Choice {
            Layout.fillWidth: true
            visible: root.isSsh
            label: strings.t("manualConnection.sshAuthMode")
            value: root.sshAuthMode
            enabled: !root.bridge.busy
            options: [
                { value: "private_key", label: strings.t("manualConnection.sshPrivateKey") },
                { value: "password", label: strings.t("manualConnection.sshPassword") },
                { value: "agent", label: strings.t("manualConnection.sshAgent") }
            ]
            onChanged: function(selected) {
                if (root.sshAuthMode !== selected) {
                    root.sshAuthMode = selected
                    root.sshPubKeyAutoHint = false
                    root.invalidateForm()
                }
            }
        }
        RowLayout {
            Layout.fillWidth: true
            visible: root.isSsh && root.sshAuthMode === "private_key"
            spacing: 6
            Field {
                Layout.fillWidth: true
                foreground: root.ink
                placeholderText: strings.t("manualConnection.sshPrivateKeyPathPlaceholder")
                readOnly: root.bridge.busy
                maximumLength: 512
                text: root.sshPrivateKeyPathText
                onTextChanged: {
                    if (root.sshPrivateKeyPathText !== text) {
                        root.sshPrivateKeyPathText = text
                        root.sshPubKeyAutoHint = false
                    }
                    root.invalidateForm()
                }
            }
            Ui.Button {
                Layout.fillWidth: false
                foreground: root.ink
                bordered: false
                background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
                text: strings.t("manualConnection.sshBrowseKey")
                enabled: !root.bridge.busy && !root.bridge.pickingKeyFile
                onClicked: root.bridge.pickSshKeyFile(strings.t("manualConnection.sshBrowseKeyTitle"))
            }
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.isSsh && root.sshAuthMode === "private_key" && root.sshPubKeyAutoHint
            textFormat: Text.PlainText
            color: root.accent
            wrapMode: Text.Wrap
            text: strings.t("manualConnection.sshPubKeySwitched")
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.isSsh && root.sshAuthMode === "private_key"
            textFormat: Text.PlainText
            color: root.ink
            opacity: 0.7
            wrapMode: Text.Wrap
            text: strings.t("manualConnection.sshKeyHint")
        }
        Field {
            Layout.fillWidth: true
            visible: root.isSsh && root.sshAuthMode === "agent"
            foreground: root.ink
            placeholderText: strings.t("manualConnection.sshAgentSocketPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 512
            text: root.sshAgentSocketText
            onTextChanged: {
                if (root.sshAgentSocketText !== text) root.sshAgentSocketText = text
                root.invalidateForm()
            }
        }
        Field {
            Layout.fillWidth: true
            visible: root.isSsh && root.sshAuthMode === "agent"
            foreground: root.ink
            placeholderText: strings.t("manualConnection.sshAgentIdentityPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 160
            text: root.sshAgentIdentityText
            onTextChanged: {
                if (root.sshAgentIdentityText !== text) root.sshAgentIdentityText = text
                root.invalidateForm()
            }
        }
        SecretField {
            Layout.fillWidth: true
            visible: root.isSsh && root.sshAuthMode === "password"
            placeholderText: strings.t("manualConnection.passwordPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 255
            text: root.passwordText
            onTextChanged: {
                if (root.passwordText !== text) root.passwordText = text
                root.invalidateForm()
            }
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.isSsh
            textFormat: Text.PlainText
            color: root.ink
            opacity: 0.75
            wrapMode: Text.Wrap
            text: root.bridge.discoveredHostKey
                ? (root.bridge.discoveredHostKey.already_known
                    ? strings.t("manualConnection.sshHostKeyKnown")
                        .arg(root.bridge.discoveredHostKey.algorithm)
                        .arg(root.bridge.discoveredHostKey.fingerprint_sha256)
                    : strings.t("manualConnection.sshHostKeyFound")
                        .arg(root.bridge.discoveredHostKey.algorithm)
                        .arg(root.bridge.discoveredHostKey.fingerprint_sha256))
                : strings.t("manualConnection.sshHostKeyAutoHint")
        }
        Ui.Button {
            Layout.fillWidth: true
            visible: root.isSsh
            foreground: root.ink
            bordered: false
            background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
            text: root.sshAdvancedOpen
                ? strings.t("manualConnection.sshHideAdvanced")
                : strings.t("manualConnection.sshShowAdvanced")
            enabled: !root.bridge.busy
            onClicked: root.sshAdvancedOpen = !root.sshAdvancedOpen
        }
        ColumnLayout {
            Layout.fillWidth: true
            visible: root.isSsh && root.sshAdvancedOpen
            spacing: 6
            Field {
                Layout.fillWidth: true
                foreground: root.ink
                placeholderText: strings.t("manualConnection.sshHostKeyPlaceholder")
                readOnly: root.bridge.busy
                maximumLength: 2048
                text: root.sshHostKeyText
                onTextChanged: {
                    if (root.sshHostKeyText !== text) root.sshHostKeyText = text
                    root.invalidateForm()
                }
            }
            Ui.Button {
                Layout.fillWidth: true
                foreground: root.accent
                bordered: false
                background: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.14)
                text: root.bridge.busy && root.bridge.notice === "discovering_host_key"
                    ? strings.t("manualConnection.working")
                    : strings.t("manualConnection.sshDiscoverButton")
                enabled: root.bridge.allowed && !root.bridge.busy && !root.bridge.reviewBlocked
                onClicked: root.bridge.discoverHostKey(root.hostText, root.portText, null)
            }
        }

        // Transport (external protocols with multiple transports)
        Choice {
            Layout.fillWidth: true
            visible: root.availableTransports.length > 1
            label: strings.t("manualConnection.transport")
            value: root.transport
            enabled: !root.bridge.busy
            options: [
                { value: "tcp", label: "TCP" },
                { value: "websocket", label: "WebSocket" },
                { value: "grpc", label: "gRPC" }
            ]
            onChanged: function(selected) { root.selectTransport(selected) }
        }
        Field {
            Layout.fillWidth: true
            visible: root.transport === "websocket"
            foreground: root.ink
            placeholderText: strings.t("manualConnection.wsPathPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 1024
            text: root.wsPathText
            onTextChanged: {
                if (root.wsPathText !== text) root.wsPathText = text
                root.invalidateForm()
            }
        }
        Field {
            Layout.fillWidth: true
            visible: root.transport === "websocket"
            foreground: root.ink
            placeholderText: strings.t("manualConnection.wsHostPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 253
            text: root.wsHostText
            onTextChanged: {
                if (root.wsHostText !== text) root.wsHostText = text
                root.invalidateForm()
            }
        }
        Field {
            Layout.fillWidth: true
            visible: root.transport === "grpc"
            foreground: root.ink
            placeholderText: strings.t("manualConnection.grpcServicePlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 128
            text: root.grpcServiceNameText
            onTextChanged: {
                if (root.grpcServiceNameText !== text) root.grpcServiceNameText = text
                root.invalidateForm()
            }
        }

        // Security (TLS / REALITY / None)
        Choice {
            Layout.fillWidth: true
            visible: root.availableSecurities.length > 1
            label: strings.t("manualConnection.security")
            value: root.security
            enabled: !root.bridge.busy
            options: root.availableSecurities.map(function(item) {
                if (item === "tls") return { value: "tls", label: "TLS" }
                if (item === "reality") return { value: "reality", label: "REALITY" }
                return { value: "none", label: strings.t("manualConnection.none") }
            })
            onChanged: function(selected) { root.selectSecurity(selected) }
        }
        Field {
            Layout.fillWidth: true
            visible: root.isExternal && (root.security === "tls" || root.security === "reality")
            foreground: root.ink
            placeholderText: strings.t("manualConnection.sniPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 253
            text: root.serverNameText
            onTextChanged: {
                if (root.serverNameText !== text) root.serverNameText = text
                root.invalidateForm()
            }
        }
        Choice {
            Layout.fillWidth: true
            visible: root.isExternal && root.security === "tls"
            label: strings.t("manualConnection.alpn")
            value: root.alpnMode
            enabled: !root.bridge.busy
            options: [
                { value: "", label: strings.t("manualConnection.defaultOption") },
                { value: "h2", label: "h2" },
                { value: "http/1.1", label: "http/1.1" },
                { value: "h2,http/1.1", label: "h2, http/1.1" }
            ]
            onChanged: function(selected) {
                if (root.alpnMode !== selected) {
                    root.alpnMode = selected
                    root.invalidateForm()
                }
            }
        }
        Choice {
            Layout.fillWidth: true
            visible: root.isExternal && (root.security === "tls" || root.security === "reality")
            label: strings.t("manualConnection.fingerprint")
            value: root.fingerprint
            enabled: !root.bridge.busy
            options: root.security === "reality"
                ? [
                    { value: "chrome", label: "chrome" },
                    { value: "firefox", label: "firefox" },
                    { value: "safari", label: "safari" }
                ]
                : [
                    { value: "", label: strings.t("manualConnection.none") },
                    { value: "chrome", label: "chrome" },
                    { value: "firefox", label: "firefox" },
                    { value: "safari", label: "safari" }
                ]
            onChanged: function(selected) {
                if (root.fingerprint !== selected) {
                    root.fingerprint = selected
                    root.invalidateForm()
                }
            }
        }
        SecretField {
            Layout.fillWidth: true
            visible: root.isExternal && root.security === "reality"
            placeholderText: strings.t("manualConnection.realityPublicKeyPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 64
            text: root.realityPublicKeyText
            onTextChanged: {
                if (root.realityPublicKeyText !== text) root.realityPublicKeyText = text
                root.invalidateForm()
            }
        }
        Field {
            Layout.fillWidth: true
            visible: root.isExternal && root.security === "reality"
            foreground: root.ink
            placeholderText: strings.t("manualConnection.realityShortIdPlaceholder")
            readOnly: root.bridge.busy
            maximumLength: 16
            text: root.realityShortIdText
            onTextChanged: {
                if (root.realityShortIdText !== text) root.realityShortIdText = text
                root.invalidateForm()
            }
        }

        // Actions, errors, preview & consent
        Ui.Button {
            Layout.fillWidth: true
            foreground: root.ink
            bordered: false
            background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
            text: root.bridge.busy ? strings.t("manualConnection.working") : strings.t("manualConnection.preview")
            enabled: root.bridge.allowed && !root.bridge.busy && !root.bridge.reviewBlocked
            onClicked: root.previewConnection()
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: !!root.bridge.error
            textFormat: Text.PlainText
            color: root.danger
            wrapMode: Text.Wrap
            text: root.errorText(root.bridge.error)
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.bridge.notice === "unconfirmed"
            textFormat: Text.PlainText
            color: root.danger
            wrapMode: Text.Wrap
            text: strings.t("manualConnection.unconfirmed")
        }

        Ui.Button {
            Layout.fillWidth: true
            visible: root.bridge.reviewBlocked
            foreground: root.ink
            bordered: false
            background: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.065)
            text: root.waitingForProfileRefresh ? strings.t("manualConnection.working") : strings.t("manualConnection.refreshProfiles")
            enabled: root.bridge.allowed && !root.bridge.busy && !root.waitingForProfileRefresh
            onClicked: {
                if (root.profileBridge.load(null)) root.waitingForProfileRefresh = true
            }
        }

        Rectangle {
            Layout.fillWidth: true
            visible: !!root.bridge.preview
            implicitHeight: previewBody.implicitHeight + 24
            radius: 10
            color: Qt.rgba(root.ink.r, root.ink.g, root.ink.b, 0.055)
            ColumnLayout {
                id: previewBody
                anchors.fill: parent
                anchors.margins: 12
                spacing: 6
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    font.bold: true
                    wrapMode: Text.Wrap
                    text: root.bridge.preview?.spec?.label || ""
                }
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    wrapMode: Text.Wrap
                    text: root.bridge.preview
                        ? strings.t("manualConnection.previewLine")
                            .arg(root.bridge.preview.spec.engine)
                            .arg(root.bridge.preview.spec.protocol)
                            .arg(root.bridge.preview.spec.host)
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.spec.port))
                        : ""
                }
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    color: root.ink
                    opacity: 0.8
                    wrapMode: Text.Wrap
                    text: root.bridge.preview
                        ? strings.t("manualConnection.previewMeta")
                            .arg(root.bridge.preview.spec.transport)
                            .arg(root.bridge.preview.spec.security)
                            .arg(root.bridge.preview.has_credential
                                ? strings.t("manualConnection.credentialWillEncrypt")
                                : strings.t("manualConnection.noCredential"))
                        : ""
                }
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    visible: !!root.bridge.preview?.vless_encryption
                    textFormat: Text.PlainText
                    color: root.accent
                    wrapMode: Text.Wrap
                    text: strings.t("manualConnection.mlkem")
                }
                Text {
                    font.family: Commons.Style.font.family
                    font.pixelSize: Commons.Style.font.body
                    Layout.fillWidth: true
                    visible: (root.bridge.preview?.similar_existing ?? 0) > 0
                    textFormat: Text.PlainText
                    color: root.danger
                    wrapMode: Text.Wrap
                    text: root.bridge.preview
                        ? strings.t("manualConnection.similarWarning")
                            .arg(Commons.I18n.formatNumber(root.bridge.preview.similar_existing))
                        : ""
                }
            }
        }

        ThemedCheckBox {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: root.bridge.canCreate
            text: strings.t("manualConnection.consent")
            checked: root.confirmed
            onClicked: root.confirmed = checked
        }

        Ui.Button {
            Layout.fillWidth: true
            visible: root.bridge.canCreate
            foreground: root.accent
            bordered: false
            background: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.14)
            text: strings.t("manualConnection.save")
            enabled: root.bridge.canCreate && root.confirmed
            onClicked: root.createConnection()
        }

        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth: true
            visible: !!root.bridge.receipt
            textFormat: Text.PlainText
            color: root.accent
            wrapMode: Text.Wrap
            text: root.bridge.receipt
                ? strings.t("manualConnection.savedSummary")
                    .arg(root.bridge.receipt.profile.spec.label)
                    .arg(root.bridge.receipt.profile.id.slice(0, 8))
                : ""
        }
    }

    Connections {
        target: root.bridge
        function onClearSecrets() { root.clearSensitiveFields() }
        function onHostKeyDiscovered(discovery) {
            if (discovery && discovery.host_key) {
                root.sshHostKeyText = discovery.host_key
            }
        }
        function onKeyFilePicked(path) {
            let picked = String(path || "").trim()
            if (!picked) return
            if (picked.endsWith(".pub")) {
                picked = picked.slice(0, -4)
                root.sshPubKeyAutoHint = true
            } else {
                root.sshPubKeyAutoHint = false
            }
            root.sshPrivateKeyPathText = picked
            root.invalidateForm()
        }
    }

    Connections {
        target: root.profileBridge
        function onCompleted() {
            if (!root.waitingForProfileRefresh) return
            root.waitingForProfileRefresh = false
            root.bridge.acknowledgeProfileRefresh(root.profileBridge.checked && !root.profileBridge.error)
        }
    }
}
