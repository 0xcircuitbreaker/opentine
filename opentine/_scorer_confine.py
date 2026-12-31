"""The limits the isolated scorer child puts on itself (stdlib only, loaded by path).

:func:`limits` lowers the POSIX resource limits, :func:`unshare` leaves the
network, and :func:`files` has the kernel (Landlock) refuse every file outside the
scorer's own. They hold whatever the scorer does inside the interpreter; the audit
hook in :mod:`opentine._scorer_child` also names what was tried.
"""

import os
import sys

#: What the interpreter and its extension modules load at run time.
_LIBRARIES = ("/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/etc/ld.so.cache",
              "/etc/localtime", "/usr/share/zoneinfo", "/dev/null", "/dev/urandom")  # fmt: skip


def limits(wanted):
    if sys.platform == "win32":  # no ``resource`` module
        return False
    try:
        import resource
    except ImportError:
        return False
    table = {"RLIMIT_CPU": wanted["cpu_seconds"], "RLIMIT_AS": wanted["memory_mb"] << 20,
             "RLIMIT_FSIZE": 0, "RLIMIT_NOFILE": 256, "RLIMIT_CORE": 0}  # fmt: skip
    done = True
    for name, value in table.items():
        try:
            resource.setrlimit(getattr(resource, name), (value, value))
        except (AttributeError, ValueError, OSError):
            done = name not in ("RLIMIT_CPU", "RLIMIT_AS") and done
    return done


def unshare():
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        return libc.unshare(0x10000000 | 0x40000000) == 0  # CLONE_NEWUSER | CLONE_NEWNET
    except (OSError, AttributeError):
        return False


def files(readable):
    """Whether the kernel now refuses every read outside *readable*, and every write."""
    import importlib.util

    where = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "_landlock.py")
    try:
        spec = importlib.util.spec_from_file_location("_landlock", where)
        if spec is None or spec.loader is None:
            return False
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.read_only([*readable, *_LIBRARIES, os.path.join(sys.base_prefix, "lib")])
    except (ImportError, OSError, AttributeError):
        return False
    return True
