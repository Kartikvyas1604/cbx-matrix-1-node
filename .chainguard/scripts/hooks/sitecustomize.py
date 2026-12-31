"""CanaryBox user-space Python telemetry hook (injected via PYTHONPATH).

Python imports ``sitecustomize`` automatically at interpreter startup when
its directory is on ``PYTHONPATH``.  The hook wraps ``builtins.open``,
``io.open``, ``os.open``, ``subprocess.Popen``, and
``socket.socket.connect``, appending one JSONL record per event to
``$CANARYBOX_HOOK_LOG``.  It skips reads inside Python's own stdlib
installation prefixes (zero package-manager noise) and never raises: a
telemetry failure must never break pip or the detonated package.
"""

from __future__ import annotations

import builtins
import io
import json
import os
import socket
import subprocess
import sys
import time

_LOG_PATH = os.environ.get("CANARYBOX_HOOK_LOG") or ""

_WRITE_FLAGS = (
    getattr(os, "O_WRONLY", 0)
    | getattr(os, "O_RDWR", 0)
    | getattr(os, "O_CREAT", 0)
    | getattr(os, "O_TRUNC", 0)
    | getattr(os, "O_APPEND", 0)
    | getattr(os, "O_EXCL", 0)
)


def _record(op: str, target: object) -> None:
    if not _LOG_PATH:
        return
    if target is None:
        return
    try:
        payload = json.dumps(
            {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "op": op, "target": str(target)}
        )
        # io.FileIO bypasses the wrapped builtins.open/os.open on purpose:
        # recording our own telemetry writes would be noise.
        with io.FileIO(_LOG_PATH, "ab") as sink:
            sink.write((payload + "\n").encode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 - telemetry must never break the host
        pass


def _target_of(file_obj: object) -> str | None:
    try:
        if isinstance(file_obj, int):
            return None  # raw file descriptor: no path available
        if hasattr(file_obj, "__fspath__"):
            return os.fspath(file_obj)
        if isinstance(file_obj, bytes):
            return file_obj.decode("utf-8", errors="replace")
        return str(file_obj)
    except Exception:  # noqa: BLE001
        return None


def _path_str(value: object) -> str:
    try:
        return os.fspath(value) if hasattr(value, "__fspath__") else str(value)
    except Exception:  # noqa: BLE001
        return str(value)


_PREFIXES = tuple(
    {
        os.path.abspath(prefix)
        for prefix in (sys.prefix, sys.base_prefix, getattr(sys, "exec_prefix", ""), getattr(sys, "stdlib_prefix", ""))
        if prefix
    }
)


def _inside_stdlib(path: str) -> bool:
    try:
        resolved = os.path.abspath(path)
    except Exception:  # noqa: BLE001
        return False
    for prefix in _PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + os.sep):
            return True
    return False


_ORIG_BUILTIN_OPEN = builtins.open
_ORIG_IO_OPEN = io.open
_ORIG_OS_OPEN = os.open
_ORIG_POPEN_INIT = subprocess.Popen.__init__
_ORIG_SOCKET_CONNECT = socket.socket.connect


def _open(file: object, mode: str = "r", *args: object, **kwargs: object):
    try:
        target = _target_of(file)
        if target is not None and not _inside_stdlib(target):
            writing = any(flag in mode for flag in ("w", "a", "x", "+"))
            _record("builtins.open:w" if writing else "builtins.open", target)
    except Exception:  # noqa: BLE001
        pass
    return _ORIG_BUILTIN_OPEN(file, mode, *args, **kwargs)


def _io_open(file: object, mode: str = "r", *args: object, **kwargs: object):
    try:
        target = _target_of(file)
        if target is not None and not _inside_stdlib(target):
            writing = any(flag in mode for flag in ("w", "a", "x", "+"))
            _record("io.open:w" if writing else "io.open", target)
    except Exception:  # noqa: BLE001
        pass
    return _ORIG_IO_OPEN(file, mode, *args, **kwargs)


def _os_open(path: object, flags: int, *args: object, **kwargs: object):
    try:
        target = _target_of(path)
        if target is not None and not _inside_stdlib(target):
            writing = bool(flags & _WRITE_FLAGS)
            _record("os.open:w" if writing else "os.open", target)
    except Exception:  # noqa: BLE001
        pass
    return _ORIG_OS_OPEN(path, flags, *args, **kwargs)


def _popen_init(self: subprocess.Popen, args: object, *rest: object, **kwargs: object):
    try:
        if isinstance(args, (list, tuple)):
            try:
                command = subprocess.list2cmdline(list(args))
            except Exception:  # noqa: BLE001
                command = " ".join(str(part) for part in args)
        else:
            command = str(args)
        _record("subprocess.Popen", command)
    except Exception:  # noqa: BLE001
        pass
    return _ORIG_POPEN_INIT(self, args, *rest, **kwargs)


def _socket_connect(self: socket.socket, address: object):
    try:
        if isinstance(address, tuple) and address and isinstance(address[0], str):
            host = address[0]
            port = address[1] if len(address) > 1 else ""
            _record("socket.connect", f"{host}:{port}".rstrip(":"))
        elif isinstance(address, tuple) and address and isinstance(address[0], bytes):
            _record("socket.connect", address[0].decode("utf-8", errors="replace"))
        else:
            _record("socket.connect", str(address))
    except Exception:  # noqa: BLE001
        pass
    return _ORIG_SOCKET_CONNECT(self, address)


def _install() -> None:
    if not _LOG_PATH:
        return
    builtins.open = _open  # type: ignore[assignment]
    io.open = _io_open  # type: ignore[assignment]
    os.open = _os_open  # type: ignore[assignment]
    subprocess.Popen.__init__ = _popen_init  # type: ignore[method-assign]
    socket.socket.connect = _socket_connect  # type: ignore[method-assign]


_install()
