"""UAC elevation.

GprzSS is half a scanner without Administrator, so it asks Windows for elevation
on every launch instead of printing a reminder to the user. The relaunched copy
carries ELEVATED_FLAG, which stops a prompt loop if Windows hands back a token
that still does not read as admin.
"""
from __future__ import annotations

import os
import sys

ELEVATED_FLAG = "--elevated"
SKIP_FLAG = "--no-elevate"

ALREADY = "already"
RELAUNCHED = "relaunched"
DECLINED = "declined"
SKIPPED = "skipped"


def is_frozen() -> bool:
    """True when this is the PyInstaller exe rather than a python call."""
    return bool(getattr(sys, "frozen", False))


def relaunch_command(argv) -> list:
    """The exact command line that reruns this build elevated."""
    args = [part for part in argv if part not in (SKIP_FLAG, ELEVATED_FLAG)]
    if is_frozen():
        return [sys.executable] + args + [ELEVATED_FLAG]
    script = os.path.abspath(sys.argv[0])
    return [sys.executable, script] + args + [ELEVATED_FLAG]


def needs_elevation(admin: bool, argv) -> bool:
    """Whether this run should hand itself to a UAC prompt."""
    if admin:
        return False
    if SKIP_FLAG in argv or ELEVATED_FLAG in argv:
        return False
    return True


def ensure_admin(argv=None, admin=None, relaunch=None) -> str:
    """Ask for elevation when the process is not already elevated.

    Returns ALREADY, RELAUNCHED (the caller should exit, the elevated copy owns
    the run), DECLINED (UAC was refused, carry on and let the report say which
    checks were skipped) or SKIPPED (elevation was turned off on the command
    line, which is what CI and the tests do).
    """
    from core import winapi

    argv = list(sys.argv[1:] if argv is None else argv)
    elevated = winapi.is_admin() if admin is None else bool(admin)
    if elevated:
        return ALREADY
    if SKIP_FLAG in argv or ELEVATED_FLAG in argv:
        return SKIPPED
    start = winapi.relaunch_as_admin if relaunch is None else relaunch
    if start(relaunch_command(argv)):
        return RELAUNCHED
    return DECLINED
