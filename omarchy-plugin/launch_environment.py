"""Prepare a one-run application launch using the desktop's system routing."""
from pathlib import Path
import re
import shutil

_PROXY_ENVIRONMENT = {
    "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY",
}
_PROXY_VALUE_FLAGS = {"--proxy-server", "--proxy-pac-url", "--proxy-bypass-list"}
_PROXY_SWITCHES = ("--no-proxy-server", "--proxy-auto-detect")


def _strip_env_proxy_assignments(command: list[str]) -> list[str]:
    if not command or Path(command[0]).name != "env":
        return list(command)
    result = [command[0]]
    for argument in command[1:]:
        if "=" in argument and argument.split("=", 1)[0].upper() in _PROXY_ENVIRONMENT:
            continue
        result.append(argument)
    return result


def _strip_electron_proxy_arguments(command: list[str]) -> list[str]:
    if not command:
        raise ValueError("The application launch command is empty.")
    result = []
    skip_value = False
    value_prefixes = tuple(flag + "=" for flag in _PROXY_VALUE_FLAGS)
    env_wrapper = Path(command[0]).name == "env"
    for argument in command:
        if skip_value:
            skip_value = False
            continue
        if argument in _PROXY_VALUE_FLAGS:
            skip_value = True
            continue
        if argument.startswith(value_prefixes) or argument in _PROXY_SWITCHES:
            continue
        if env_wrapper and "=" in argument:
            variable = argument.split("=", 1)[0].upper()
            if variable in _PROXY_ENVIRONMENT:
                continue
        result.append(argument)
    return result


def normalize_antigravity(command):
    if command:
        path = Path(shutil.which(command[0]) or command[0]).resolve()
        binary = Path("/opt/Antigravity/antigravity")
        wrapper = Path.home() / ".local/bin/antigravity-smart-launcher.sh"
        if path in (wrapper.resolve(), binary.resolve()):
            return _strip_electron_proxy_arguments([str(binary), *command[1:]]), True
    return list(command), False


def prepare_direct(command: list[str], electron: bool, environment: dict[str, str], *, system_only=False):
    """Remove inherited proxy settings; Electron also needs its proxy flags removed.

    This is only an application-level override. An active Whole Device TUN remains
    in the kernel routing path and is deliberately not disabled here.
    """
    clean_environment = dict(environment)
    for key in _PROXY_ENVIRONMENT:
        clean_environment.pop(key, None)
        clean_environment.pop(key.lower(), None)

    clean_command = _strip_env_proxy_assignments(command)
    if electron:
        clean_command = _strip_electron_proxy_arguments(clean_command)
        executable_index = 0
        if Path(clean_command[0]).name == "env":
            executable_index = 1
            while (executable_index < len(clean_command)
                   and re.match(r"[a-zA-Z_][a-zA-Z0-9_]*=", clean_command[executable_index])):
                executable_index += 1
            if executable_index >= len(clean_command) or clean_command[executable_index].startswith("-"):
                raise ValueError("This Electron launcher uses unsupported env switches.")
        if not system_only:
            clean_command.insert(executable_index + 1, "--no-proxy-server")
    return clean_environment, clean_command
