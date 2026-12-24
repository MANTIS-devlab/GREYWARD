"""Selected desktop constraints shared by read-only and privileged updates."""
import json
from pathlib import Path
import re
import subprocess

from .update_window import DESKTOP_PROFILES, DUX_NAMES, NAMES

VERIFIER = Path('/usr/libexec/greyward-dms-verify')
SELECTOR = Path('/etc/greyward/dms-release')
CARDS = Path('/usr/libexec/greyward-dms-cards-verify')
CARDS_RELEASE = Path('/usr/share/greyward/dms-cards/release')
ENROLLED = Path('/etc/greyward-production-complete')


def _present(*indicators):
    for indicator in indicators:
        try:
            indicator.lstat()
            return True
        except FileNotFoundError:
            continue
    return False


def _read(verifier):
    result = subprocess.run([str(verifier), '--constraints'], check=True,
                            capture_output=True, text=True, timeout=15)
    values = json.loads(result.stdout)
    if (not isinstance(values, dict) or set(values) not in DESKTOP_PROFILES or
            any(not isinstance(v, str) or not re.fullmatch(r'[A-Za-z0-9.+_:~-]+', v)
                for v in values.values())):
        raise ValueError('Invalid selected DMS compatibility policy')
    return values


def constraints():
    # The machine-wide solver must cover both the protected login and the
    # installed ordinary shell, irrespective of the requesting user's layout.
    cards = _present(CARDS_RELEASE, CARDS)
    if not cards and not _present(SELECTOR, VERIFIER, ENROLLED):
        return {}
    protected = _read(VERIFIER)
    if not cards:
        return protected
    ordinary = _read(CARDS)
    if set(ordinary) != DUX_NAMES or any(ordinary.get(k) != v for k, v in protected.items()):
        raise ValueError('Ordinary and protected desktop requirements disagree')
    return ordinary


def dnf_options():
    # A new tuple is delivered and tested with a new runtime RPM. General
    # updates retain this tuple instead of breaking the next graphical login.
    values = constraints()
    return ['--exclude=' + ','.join(sorted(values))] if values else []
