import QtQuick
import Quickshell
import Quickshell.Io
import "../actions/DiscoverCore.js" as DiscoverCore
import "../actions/InstallCore.js" as InstallCore
import "../actions/ManageService.js" as ManageService
import "../actions/MaintainCore.js" as MaintainCore
import "../dto/MaintenancePlan.js" as MaintenancePlan
import "../dto/ServiceStatus.js" as ServiceStatus
import "../dto/BootstrapStatus.js" as BootstrapStatus
import "../dto/InstallationProgress.js" as InstallationProgress
import "../dto/InstallerDiagnostics.js" as InstallerDiagnostics
import "../dto/TransferProgress.js" as TransferProgress

Scope {
    id: root
    property url bootstrapUrl: Qt.resolvedUrl("../../bin/roxiproxy-bootstrap")
    property url bundleUrl: Qt.resolvedUrl("../../payload")
    property bool externalBusy: false
    readonly property bool localBusy: pending || worker.running || refreshQueued
    readonly property bool busy: localBusy || externalBusy
    readonly property bool installing: pending && operation === "install"
    readonly property bool managing: pending && operation === "service"
    readonly property bool maintaining: pending && operation === "maintenance"
    property string maintenanceAction: ""
    property string maintenanceTarget: ""
    property string maintenanceError: ""
    property string maintenanceOutcome: ""
    property string serviceAction: ""
    property string serviceError: ""
    property string serviceOutcome: ""
    property bool pending: false
    property bool refreshQueued: false
    property var progress: InstallationProgress.initial()
    property var transfer: null
    property var operationHistory: null
    signal transferChangedSample()
    property var installationLogs: []
    property var maintenanceLogs: []
    property double operationStartedAt: 0
    property real installationElapsed: -1
    property real maintenanceElapsed: -1
    function updateElapsed() {
        const elapsed = Math.max(0, (Date.now() - operationStartedAt) / 1000)
        if (["running","verifying_status"].includes(installationOutcome)) installationElapsed = elapsed
        if (["running","verifying_status"].includes(maintenanceOutcome)) maintenanceElapsed = elapsed
    }
    Timer {
        interval: 1000
        repeat: true
        running: ["running","verifying_status"].includes(root.installationOutcome)
            || ["running","verifying_status"].includes(root.maintenanceOutcome)
        onTriggered: root.updateElapsed()
    }
    property string installationOutcome: ""
    property string attemptedSource: ""
    property string attemptedVersion: ""
    signal phaseChanged(string stage)
    property bool started: false
    property string operation: "status"
    property var report: ({ state: "unchecked", core_version: null, can_install: false,
                            consent_required: false, detail: null, installation: null })
    property string installError: ""
    property bool takingLonger: false
    signal completed()
    signal installationCompleted(bool success)

    function finish(result) {
        if (!pending) return
        updateElapsed()
        const wasInstall = operation === "install"
        // Fence the gap between the mutation result and the authoritative refresh.
        if (wasInstall || operation === "service" || operation === "maintenance") refreshQueued = true
        pending = false
        launchDeadline.stop()
        deadline.stop()
        takingLonger = false
        report = result
        if (operation === "status") operationHistory = result.operation_history ?? null
        if (wasInstall) {
            installError = result.state === "ready" ? "" : result.detail || "INSTALL_FAILED"
            installationOutcome = result.state === "ready" ? "verifying_status" : "failed"
            installationLogs = InstallerDiagnostics.append(installationLogs, result.state === "ready" ? "info" : "error",
                result.state === "ready" ? "INSTALL_RESULT_RECHECK_REQUIRED" : installError)
            installationCompleted(result.state === "ready")
            // Re-read authoritative status, even on failure: files may have been installed.
            Qt.callLater(() => {
                if (!worker.running) {
                    root.refreshQueued = false
                    root.refresh()
                } else refreshRetry.start()
            })
        } else if (operation === "service") {
            serviceError = result.detail || ""
            serviceOutcome = serviceError ? "failed" : "verifying_status"
            queueRefresh()
        } else if (operation === "maintenance") {
            maintenanceError = result.detail || ""
            maintenanceOutcome = maintenanceError ? "failed" : "verifying_status"
            maintenanceLogs = InstallerDiagnostics.append(maintenanceLogs, maintenanceError ? "error" : "info",
                maintenanceError || "MAINTENANCE_RESULT_RECHECK_REQUIRED")
            queueRefresh()
        } else if (installationOutcome === "verifying_status") {
            installationOutcome = result.state === "ready" ? "ready" : "unverified"
            installationLogs = InstallerDiagnostics.append(installationLogs, result.state === "ready" ? "success" : "warning",
                result.state === "ready" ? "IPC_READINESS_CONFIRMED" : "IPC_READINESS_UNVERIFIED")
        }
        if (operation === "status" && installationOutcome === "failed" && !refreshQueued
            && installationLogs.length && installationLogs[installationLogs.length-1].severity === "error")
            installationLogs = InstallerDiagnostics.append(installationLogs, result.state === "error" ? "warning" : "info",
                result.state === "error" ? "STATUS_RECHECK_FAILED" : "STATUS_RECHECK_COMPLETE")
        if (operation === "status" && serviceOutcome === "verifying_status") {
            const service = result.service
            const confirmed = service?.ownership === "managed" &&
                (["start","restart"].includes(serviceAction) ? service.ready :
                serviceAction === "stop" ? service.active === "inactive" && service.main_pid === null :
                serviceAction === "enable" ? service.enabled === true : service.enabled === false)
            serviceOutcome = confirmed ? "confirmed" : "unverified"
        }
        if (operation === "status" && maintenanceOutcome === "verifying_status") {
            const service = result.service
            maintenanceOutcome = result.state === "ready" && result.core_version === maintenanceTarget
                && service?.ownership === "managed" && service.ready && service.version === maintenanceTarget
                ? "confirmed" : "unverified"
            maintenanceLogs = InstallerDiagnostics.append(maintenanceLogs, maintenanceOutcome === "confirmed" ? "success" : "warning",
                maintenanceOutcome === "confirmed" ? "MAINTENANCE_CONFIRMED" : "MAINTENANCE_UNVERIFIED")
        }
        if (operation === "status" && maintenanceOutcome === "failed"
            && maintenanceLogs.length && maintenanceLogs[maintenanceLogs.length-1].severity === "error")
            maintenanceLogs = InstallerDiagnostics.append(maintenanceLogs, result.state === "error" ? "warning" : "info",
                result.state === "error" ? "STATUS_RECHECK_FAILED" : "STATUS_RECHECK_COMPLETE")
        completed()
    }

    function queueRefresh() {
        Qt.callLater(() => {
            if (!worker.running) {
                root.refreshQueued = false
                root.refresh()
            } else refreshRetry.start()
        })
    }

    function manage(action, consent) {
        if (busy) return false
        const args = ManageService.command(bootstrapUrl, report, action, consent)
        if (!args.length) return false
        serviceAction = action
        serviceError = ""
        serviceOutcome = "running"
        return launch(args, "service")
    }

    function maintain(action, target, consent) {
        if (busy) return false
        const args = MaintainCore.command(bootstrapUrl,bundleUrl,report,action,target,consent)
        if (!args.length) return false
        maintenanceAction = action
        maintenanceTarget = target
        maintenanceError = ""
        operationStartedAt = Date.now()
        maintenanceElapsed = 0
        maintenanceLogs = InstallerDiagnostics.append([], "info", "MAINTENANCE_CONSENT_ACCEPTED")
        maintenanceOutcome = "running"
        return launch(args, "maintenance")
    }

    function launch(args, kind) {
        if (busy) return false
        pending = true
        started = false
        operation = kind
        takingLonger = false
        report = { state: kind === "install" ? "installing" : kind === "service" || kind === "maintenance" ? "managing" : "checking", core_version: null,
                   can_install: false, consent_required: false, detail: null, installation: null }
        if (!args.length) {
            finish(BootstrapStatus.failure("INVALID_BOOTSTRAP_PATH"))
            return false
        }
        launchDeadline.restart()
        deadline.interval = kind !== "status" ? 300000 : 60000
        deadline.restart()
        worker.command = args
        worker.running = true
        return true
    }

    function refresh() {
        return launch(DiscoverCore.command(bootstrapUrl, bundleUrl), "status")
    }

    function install(consent) {
        if (busy) return false
        const args = InstallCore.command(bootstrapUrl, bundleUrl, report, consent)
        if (!args.length) return false
        installError = ""
        progress = InstallationProgress.initial()
        transfer = null
        operationStartedAt = Date.now()
        installationElapsed = 0
        installationLogs = InstallerDiagnostics.append([], "info", "INSTALL_CONSENT_ACCEPTED")
        installationOutcome = "running"
        attemptedSource = report.installation.source
        attemptedVersion = report.installation.version
        return launch(args, "install")
    }

    function consumeProgress(line) {
        if (!installing && !maintaining) return
        if (line.length <= 512) {
            let event
            try { event = JSON.parse(line) } catch (_) {}
            if (event && Object.keys(event).length === 1 && event.history_warning === "HISTORY_UNAVAILABLE") {
                if (installing) installationLogs = InstallerDiagnostics.append(installationLogs, "warning", "HISTORY_UNAVAILABLE")
                if (maintaining) maintenanceLogs = InstallerDiagnostics.append(maintenanceLogs, "warning", "HISTORY_UNAVAILABLE")
                return
            }
        }
        if (!installing) return
        if (progress.current === "downloading") {
            const observed = TransferProgress.accept(transfer, line)
            if (observed !== transfer) {
                transfer = observed
                transferChangedSample()
                return
            }
        }
        const next = InstallationProgress.accept(progress, line)
        if (next === progress) return
        progress = next
        installationLogs = InstallerDiagnostics.append(installationLogs, "info", next.current)
        phaseChanged(next.current)
    }

    Timer {
        id: refreshRetry
        interval: 25
        repeat: true
        onTriggered: {
            if (!worker.running) {
                stop()
                root.refreshQueued = false
                root.refresh()
            }
        }
    }

    Timer {
        id: launchDeadline
        interval: 2000
        onTriggered: {
            if (root.pending && !root.started) {
                worker.running = false
                root.finish(BootstrapStatus.failure("BOOTSTRAP_UNAVAILABLE"))
            }
        }
    }

    Timer {
        id: deadline
        interval: 40000
        onTriggered: {
            if (!root.pending) return
            if (root.installing || root.managing || root.maintaining) {
                // Never kill a mutating installer due to a UI timeout.
                root.takingLonger = true
                if (root.installing) root.installationLogs = InstallerDiagnostics.append(root.installationLogs, "warning", "OPERATION_TAKING_LONGER")
                if (root.maintaining) root.maintenanceLogs = InstallerDiagnostics.append(root.maintenanceLogs, "warning", "OPERATION_TAKING_LONGER")
            } else {
                if (worker.running) worker.signal(9)
                root.finish(BootstrapStatus.failure("BOOTSTRAP_TIMEOUT"))
            }
        }
    }

    Process {
        id: worker
        stdout: StdioCollector { id: output }
        stderr: SplitParser { onRead: line => root.consumeProgress(line) }
        onStarted: {
            root.started = true
            launchDeadline.stop()
        }
        onExited: function(exitCode, exitStatus) {
            if (!root.pending) return
            if (root.operation === "service") {
                const error = ServiceStatus.decodeResult(output.text, exitCode, exitStatus, root.serviceAction)
                root.finish(error ? BootstrapStatus.failure(error) : { state: "checking", detail: null, service: null })
            } else if (root.operation === "maintenance") {
                const error = MaintenancePlan.decodeResult(output.text, exitCode, exitStatus, root.maintenanceAction, root.maintenanceTarget)
                root.finish(error ? BootstrapStatus.failure(error) : {state:"checking",detail:null,service:null})
            } else
                root.finish(BootstrapStatus.decode(output.text, exitCode, exitStatus, root.operation === "install"))
        }
    }
}
