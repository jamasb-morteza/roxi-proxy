import QtQuick
import Quickshell
import Quickshell.Io
import "services" as Host

// Test-only minimal IPC host using Omarchy's actual PluginRegistry and scanner.
// No production desktop, bar surfaces or legacy proxy worker is instantiated.
ShellRoot {
    id: root
    property var config: ({bar: {layout: {}}, plugins: []})
    Host.PluginRegistry {
        id: registry
        firstPartyDir: Quickshell.env("OMARCHY_PATH") + "/shell/plugins"
        deferWatcher: true
        shellConfigProvider: () => root.config
        shellConfigMutator: mutate => {
            const next = JSON.parse(JSON.stringify(root.config))
            mutate(next)
            root.config = next
        }
    }
    IpcHandler {
        target: "shell"
        function rescanPlugins(): void { registry.rescan() }
        function reloadPlugins(): void { registry.rescan() }
        function listPlugins(): string {
            return JSON.stringify(Object.values(registry.installedPlugins).map(p => ({
                id: p.id, name: p.name, kinds: p.kinds,
                enabled: registry.inBar(p.id), firstParty: !!p.__isFirstParty
            })))
        }
        function enablePlugin(id: string, placement: string): string {
            return registry.setEnabled(id,true,JSON.parse(placement)) ? "ok" : "unknown"
        }
        function setPluginEnabled(id: string, enabled: string): string {
            return registry.setEnabled(id,enabled === "true") ? "ok" : "unknown"
        }
    }
}
