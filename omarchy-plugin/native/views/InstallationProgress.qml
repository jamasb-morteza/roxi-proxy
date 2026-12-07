import QtQuick
import "../dto/TransferProgress.js" as TransferProgress

InstallerProgressCard {
    id: root
    required property var bridge
    visible: bridge.installationOutcome !== ""
    heading: qsTr("RoxiProxy Core · Installation")
    subtitle: qsTr("Release %1 · %2").arg(bridge.attemptedVersion).arg(
        bridge.attemptedSource === "bundled" ? qsTr("Bundled release") : qsTr("Online acquisition"))
    operationActive: bridge.installationOutcome === "running" || bridge.installationOutcome === "verifying_status"
    outcome: bridge.installationOutcome
    entries: bridge.installationLogs
    readonly property var currentTransfer: bridge.progress.current === "downloading" ? bridge.transfer : null
    transferFraction: currentTransfer && currentTransfer.total !== null ? currentTransfer.received / currentTransfer.total : -1
    transferLabel: currentTransfer ? qsTr("File %1 / 4 · %2").arg(TransferProgress.fileIndex(currentTransfer.file)).arg(currentTransfer.file) : ""
    transferSummary: {
        const t = currentTransfer
        if (!t) return ""
        let parts = [TransferProgress.formatBytes(t.received) + (t.total === null
            ? " · " + qsTr("Size unknown") : " / " + TransferProgress.formatBytes(t.total))]
        if (t.bytes_per_second !== null) parts.push(qsTr("%1/s avg").arg(TransferProgress.formatBytes(t.bytes_per_second)))
        if (t.eta_seconds !== null && !t.complete) parts.push(qsTr("ETA ~%1 s (file)").arg(t.eta_seconds))
        if (t.complete) parts.push(qsTr("Transfer complete, verification pending"))
        return parts.join(" · ")
    }
    elapsedSeconds: bridge.installationElapsed
    stages: labels.map((label, index) => ({label: label, status: rowStatus(index)}))
    summary: operationActive
        ? qsTr("You may close this panel. Do not exit or reload the shell during installation.")
        : outcome === "ready" ? qsTr("Verified readiness at completion. Unreported stages were not independently observed.")
        : qsTr("Installation did not finish with verified readiness. Review refreshed Core status.")

    readonly property var labels: [
        qsTr("Check existing Core"),
        bridge.progress.stages[1] === "downloading" ||
            (bridge.progress.stages.length < 2 && bridge.attemptedSource === "online")
            ? qsTr("Acquire signed release") : qsTr("Read bundled release"),
        qsTr("Verify signature and checksums"),
        qsTr("Install verified files"),
        qsTr("Start service and verify IPC"),
        qsTr("Enable startup at login"),
        qsTr("Refresh Core status")
    ]
    function completedRow(row) {
        const index = bridge.progress.index
        if (row === 0) return index >= 1
        if (row === 1) return index >= 2
        if (row === 2) return index >= 3
        if (row === 3) return index >= 4
        if (row === 4) return index >= 6
        if (row === 5) return index >= 7
        return outcome === "ready"
    }
    function rowStatus(row) {
        if (completedRow(row)) return "done"
        const index = bridge.progress.index
        const checking = outcome === "verifying_status" || outcome === "unverified"
        const observed = checking ? row === 6 : row < 4 ? index === row : row === 4 ? index === 5 : row === 5 ? index === 6 : false
        if (observed && operationActive) return "running"
        if (observed && (outcome === "failed" || outcome === "unverified")) return "failed"
        return operationActive ? "pending" : "unreported"
    }
}
