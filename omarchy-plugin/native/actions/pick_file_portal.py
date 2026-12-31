#!/usr/bin/python3
"""Open the OS desktop-portal file chooser (with optional starting folder).

Needed because Omarchy runs Quickshell with QT_NO_XDG_DESKTOP_PORTAL=1, which
otherwise forces QtQuick.Dialogs onto a non-native fallback popup.
"""
import argparse
import os
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib

ANSWER_TIMEOUT_SEC = 600
EXIT_NOTHING_PICKED = 1
EXIT_CHOOSER_FAILED = 2


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--title", default="Select file")
    parser.add_argument("--directory", action="store_true")
    parser.add_argument("--start-dir", default="")
    args, unknown = parser.parse_known_args()
    if unknown:
        print(f"pick_file_portal: unknown option {unknown[0]}", file=sys.stderr)
        return EXIT_CHOOSER_FAILED

    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    loop = GLib.MainLoop()
    uris = []

    def on_response(_connection, _sender, _path, _interface, _signal, params):
        code, results = params.unpack()
        if code == 0:
            uris.extend(results.get("uris", []))
        loop.quit()

    def subscribe(path):
        bus.signal_subscribe(
            "org.freedesktop.portal.Desktop",
            "org.freedesktop.portal.Request",
            "Response",
            path,
            None,
            Gio.DBusSignalFlags.NONE,
            on_response,
        )

    token = f"roxiproxy{os.getpid()}"
    sender = bus.get_unique_name()[1:].replace(".", "_")
    predicted = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"
    subscribe(predicted)

    options = {
        "handle_token": GLib.Variant("s", token),
        "multiple": GLib.Variant("b", False),
    }
    if args.directory:
        options["directory"] = GLib.Variant("b", True)

    start_dir = os.path.expanduser(args.start_dir) if args.start_dir else ""
    if start_dir and os.path.isdir(start_dir):
        options["current_folder"] = GLib.Variant("ay", os.fsencode(start_dir) + b"\0")

    handle = bus.call_sync(
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.FileChooser",
        "OpenFile",
        GLib.Variant("(ssa{sv})", ("", args.title, options)),
        None,
        Gio.DBusCallFlags.NONE,
        -1,
        None,
    ).unpack()[0]

    if handle != predicted:
        subscribe(handle)

    GLib.timeout_add_seconds(ANSWER_TIMEOUT_SEC, loop.quit)
    loop.run()

    for uri in uris:
        print(GLib.filename_from_uri(uri)[0])

    return 0 if uris else EXIT_NOTHING_PICKED


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GLib.Error as error:
        print(f"pick_file_portal: {error.message}", file=sys.stderr)
        sys.exit(EXIT_CHOOSER_FAILED)
