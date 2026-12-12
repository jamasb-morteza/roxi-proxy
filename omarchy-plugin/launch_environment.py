"""Prepare a one-run application launch using the desktop's system routing."""
from pathlib import Path
import re
import shutil

_PROXY_ENVIRONMENT = {
    "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY",
}
_PROXY_VALUE_FLAGS = {"--proxy-server", "--proxy-pac-url", "--proxy-bypass-list"}
_PROXY_SWITCHES = ("--no-proxy-server", "--proxy-auto-detect")


def _clean_environment(environment):
    return {key: value for key, value in environment.items()
            if key.upper() not in _PROXY_ENVIRONMENT}


def _clean_command(command):
    """Preserve application arguments; only inspect the env launcher prefix."""
    if not command or not command[0]:
        raise ValueError("The application launch command is empty.")
    if Path(command[0]).name != "env":
        return list(command), 0
    prefix = [command[0]]
    index = 1
    if index < len(command) and command[index] == "--":
        prefix.append(command[index])
        index += 1
    while index < len(command) and re.match(r"[a-zA-Z_][a-zA-Z0-9_]*=", command[index]):
        assignment = command[index]
        if assignment.split("=", 1)[0].upper() not in _PROXY_ENVIRONMENT:
            prefix.append(assignment)
        index += 1
    if index >= len(command) or not command[index] or command[index].startswith("-"):
        raise ValueError("This application launcher uses unsupported env switches.")
    return [*prefix, *command[index:]], len(prefix)


def _strip_electron_proxy_arguments(command, *, managed=False):
    clean, executable_index = _clean_command(command)
    result = clean[:executable_index + 1]
    args = clean[executable_index + 1:]
    value_prefixes = tuple(flag + "=" for flag in _PROXY_VALUE_FLAGS)
    index = 0
    while index < len(args):
        argument = args[index]
        if argument == "--":
            result.extend(args[index:])
            break
        if argument in _PROXY_VALUE_FLAGS:
            if index + 1 >= len(args) or args[index + 1].startswith("--"):
                raise ValueError("An existing Electron proxy flag is missing its value.")
            index += 2
            continue
        if not (argument.startswith(value_prefixes) or argument in _PROXY_SWITCHES
                or managed and argument in ("--enable-quic", "--disable-quic")):
            result.append(argument)
        index += 1
    return result, executable_index


def application_proxy_scheme(command, engine):
    """Known ChatGPT/Codex clients need HTTP proxy environment support.

    Only legacy sing-box configures a mixed inbound. A SOCKS-only engine
    cannot be treated as an HTTP proxy without a separately verified bridge.
    """
    clean, index = _clean_command(command)
    value = clean[index]
    executable = Path(shutil.which(value) or value).resolve()
    http_clients = {Path("/usr/bin/chatgpt"), Path("/usr/lib/chatgpt/ChatGPT"),
                    Path("/usr/lib/chatgpt/resources/codex")}
    if executable in http_clients:
        return "http" if engine == "sing-box" else None
    return "socks5h"


def prepare_proxy(port, command, electron, environment, *, scheme="socks5h"):
    """Configure one selected SOCKS endpoint without conflicting inherited options."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid local proxy port.")
    if scheme not in ("socks5h", "http"):
        raise ValueError("Unsupported local proxy protocol.")
    env = _clean_environment(environment)
    for key in ("all_proxy", "http_proxy", "https_proxy"):
        env[key] = env[key.upper()] = f"{scheme}://127.0.0.1:{port}"
    if electron:
        clean, index = _strip_electron_proxy_arguments(command, managed=True)
        chromium_scheme = "socks5" if scheme == "socks5h" else scheme
        clean[index + 1:index + 1] = [
            f"--proxy-server={chromium_scheme}://127.0.0.1:{port}", "--disable-quic",
        ]
    else:
        clean, _ = _clean_command(command)
    return env, clean


def normalize_antigravity(command):
    if command:
        path = Path(shutil.which(command[0]) or command[0]).resolve()
        binary = Path("/opt/Antigravity/antigravity")
        wrapper = Path.home() / ".local/bin/antigravity-smart-launcher.sh"
        if path in (wrapper.resolve(), binary.resolve()):
            return _strip_electron_proxy_arguments([str(binary), *command[1:]])[0], True
    return list(command), False


def prepare_direct(command: list[str], electron: bool, environment: dict[str, str], *, system_only=False):
    """Remove inherited proxy settings; Electron also needs its proxy flags removed.

    This is only an application-level override. An active Whole Device TUN remains
    in the kernel routing path and is deliberately not disabled here.
    """
    clean_environment = _clean_environment(environment)
    if electron:
        clean_command, executable_index = _strip_electron_proxy_arguments(command)
        if not system_only:
            clean_command.insert(executable_index + 1, "--no-proxy-server")
    else:
        clean_command, _ = _clean_command(command)
    return clean_environment, clean_command
