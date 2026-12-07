"""Backward-compatible application launch strategy selection."""
from .detector import detect_desktop


def parse_mode(value):
    if value == 'auto':
        return 'auto'
    if value in ('true', True):
        return True
    if value in ('false', False):
        return False
    raise ValueError('Choose Automatic, Standard or Electron compatibility.')


def electron_enabled(mode, desktop=None):
    if mode is True:
        return True
    if mode != 'auto':
        return False
    if desktop is None:
        return False
    result = detect_desktop(desktop)
    return result['runtime'] == 'Electron' and result['confidence'] == 'high'
