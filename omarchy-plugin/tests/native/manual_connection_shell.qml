import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/ManualConnection.js" as DTO

ShellRoot {
    id: root
    property int step: 0
    property string mlkemKey: Quickshell.env("ROXI_TEST_MLKEM") ?? ""
    property string sshHostKey: Quickshell.env("ROXI_TEST_SSH_HOST_KEY") ?? ""
    property string sshPassword: "super-secret-ssh-password"
    property string vlessUuid: "f7af8e27-47c3-4f89-847b-9ecfaeb2a462"
    property string socksPassword: "super-secret-socks-password"
    function fail(message) { console.error("ROXI_FAIL " + message); Qt.quit() }
    function require(condition, message) { if (!condition) throw new Error(message) }

    H.ProfileInventoryBridge { id: profiles; allowed: true }
    H.ManualConnectionBridge {
        id: manual
        allowed: true
        onCompleted: {
            try {
                if (root.step === 0) {
                    require(operation === "preview" && preview && preview.spec.label === "<img src=x>", "socks5 preview label")
                    require(preview.spec.engine === "native" && preview.spec.protocol === "socks5", "socks5 preview spec")
                    require(preview.has_credential === true && preview.writes_performed === false && preview.runtime_ready === false, "socks5 preview flags")
                    require(preview.existing_profiles === 0 && preview.similar_existing === 0, "socks5 preview counts")
                    const rawPreview = JSON.stringify(preview)
                    require(!rawPreview.includes(root.socksPassword), "socks5 preview leaked password")
                    const forged = JSON.parse(rawPreview)
                    forged.password = "leaked"
                    require(DTO.decodePreview(JSON.stringify({ schema_version: 1, ok: true, data: forged, error: null }), 0, 0).error === "INVALID_RESPONSE", "forged preview rejected")
                    require(!panel.createConnection(), "consent gate enforced")
                    root.step = 1
                    Qt.callLater(() => {
                        panel.confirmed = true
                        if (!panel.createConnection()) root.fail("socks5 create action")
                    })
                } else if (root.step === 1) {
                    require(operation === "create" && receipt && receipt.runtime_ready === false && notice === "committed", "socks5 receipt")
                    require(receipt.profile.revision === 1 && receipt.profile.has_credential === true, "socks5 stored metadata")
                    require(panel.passwordText === "", "socks5 password cleared after save")
                    require(DTO.decodeReceipt(JSON.stringify({ schema_version: 1, ok: true, data: { schema_version: 1, runtime_ready: true, profile: receipt.profile }, error: null }), 0, 0, null).error === "INVALID_RESPONSE", "forged receipt rejected")
                    root.step = 2
                    Qt.callLater(() => {
                        panel.selectProtocol("vless")
                        panel.engine = "xray"
                        panel.selectSecurity("none")
                        panel.labelText = "Quantum Manual"
                        panel.hostText = "quantum.example"
                        panel.portText = "443"
                        panel.uuidText = root.vlessUuid
                        panel.vlessEncryptionText = "mlkem768x25519plus.native.1rtt." + root.mlkemKey
                        if (!panel.previewConnection()) root.fail("xray preview action")
                    })
                } else if (root.step === 2) {
                    require(operation === "preview" && preview && preview.vless_encryption === true, "xray preview flag")
                    require(preview.spec.engine === "xray" && preview.existing_profiles === 1, "xray preview engine/count")
                    const rawPreview = JSON.stringify(preview)
                    require(!rawPreview.includes(root.vlessUuid) && !rawPreview.includes(root.mlkemKey), "xray preview leaked secret")
                    root.step = 3
                    Qt.callLater(() => {
                        panel.confirmed = true
                        if (!panel.createConnection()) root.fail("xray create action")
                    })
                } else if (root.step === 3) {
                    require(operation === "create" && receipt && receipt.profile.spec.engine === "xray" && receipt.runtime_ready === false, "xray receipt")
                    require(panel.uuidText === "" && panel.vlessEncryptionText === "", "xray secrets cleared after save")
                    root.step = 4
                    Qt.callLater(() => {
                        panel.selectProtocol("ssh")
                        panel.labelText = "SSH Password Manual"
                        panel.hostText = "ssh.example"
                        panel.portText = "22"
                        panel.sshUsernameText = "ops_user"
                        panel.sshHostKeyText = root.sshHostKey
                        panel.sshAuthMode = "password"
                        panel.passwordText = root.sshPassword
                        if (!panel.previewConnection()) root.fail("ssh password preview action")
                    })
                } else if (root.step === 4) {
                    require(operation === "preview" && preview && preview.spec.engine === "openssh" && preview.spec.protocol === "ssh", "ssh password preview spec")
                    require(preview.has_credential === true && preview.existing_profiles === 2, "ssh password preview flag/count")
                    const rawPreview = JSON.stringify(preview)
                    require(!rawPreview.includes(root.sshPassword) && !rawPreview.includes(root.sshHostKey), "ssh password preview leaked secret")
                    root.step = 5
                    Qt.callLater(() => {
                        panel.confirmed = true
                        if (!panel.createConnection()) root.fail("ssh password create action")
                    })
                } else {
                    require(operation === "create" && receipt && receipt.profile.spec.engine === "openssh" && receipt.runtime_ready === false, "ssh password receipt")
                    require(panel.passwordText === "" && panel.sshHostKeyText === "", "ssh secrets cleared after save")
                    panel.passwordText = "ephemeral-secret"
                    allowed = false
                    require(!canCreate && !preview && panel.passwordText === "", "permission withdrawal cleared secrets")
                    console.log("ROXI_PASS actual QML manual connection preview and create lifecycle")
                    Qt.quit()
                }
            } catch (error) {
                root.fail(error.message)
            }
        }
    }

    V.ManualConnection {
        id: panel
        width: 380
        bridge: manual
        profileBridge: profiles
        collapsible: false
        expanded: true
    }

    Component.onCompleted: Qt.callLater(() => {
        try {
            require(DTO.buildPayload({ label: "", protocol: "socks5", engine: "native", host: "proxy.example", port: "1080" }).error === "INVALID_LABEL", "empty label gate")
            require(DTO.buildPayload({ label: "Bad Port", protocol: "socks5", engine: "native", host: "proxy.example", port: "70000" }).error === "INVALID_PORT", "invalid port gate")
            require(DTO.buildPayload({ label: "Bad Engine", protocol: "socks5", engine: "xray", host: "proxy.example", port: "1080" }).error === "INVALID_ENGINE", "invalid engine gate")
            require(DTO.buildPayload({ label: "Oversize", protocol: "vless", engine: "xray", host: "proxy.example", port: "443", transport: "tcp", security: "none", uuid: root.vlessUuid, vlessEncryption: "x".repeat(25000) }).error === "PAYLOAD_TOO_LARGE", "oversize payload gate")

            panel.labelText = "<img src=x>"
            panel.hostText = "socks.example"
            panel.portText = "1080"
            panel.useAuth = true
            panel.usernameText = "alice"
            panel.passwordText = root.socksPassword
            require(panel.previewConnection(), "socks5 preview launch")
            require(!panel.previewConnection(), "overlap gate")
        } catch (error) {
            root.fail(error.message)
        }
    })

    Timer { interval: 30000; running: true; onTriggered: root.fail("deadline") }
}
