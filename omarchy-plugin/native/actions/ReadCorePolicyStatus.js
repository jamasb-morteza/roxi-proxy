.pragma library
function wholeDeviceCommand(home) {
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    return [home.replace(/\/$/, "") + "/.local/bin/roxiproxy", "routing", "whole-device-show", "--json"]
}
function savedAppsCommand(home) {
    if (typeof home !== "string" || !home.startsWith("/") || /[\x00\r\n]/.test(home)) return []
    return [home.replace(/\/$/, "") + "/.local/bin/roxiproxy", "application", "preflight-apps", "--json"]
}
