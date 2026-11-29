"""Owner-only file creation helpers shared by the supervisor and CLI.

Mirrors the plugin's token-writing primitives: on Windows the file is created
with a protected DACL granting access only to the owner before any byte is
written; on POSIX it is created with mode 0600 and O_EXCL.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Union

PathLike = Union[str, os.PathLike]


def create_private_file(path: PathLike, content: bytes = b"") -> None:
    """Create a new file (fails if it exists) readable only by the current user."""
    target = os.fspath(path)
    if os.name != "nt":
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        return

    import ctypes
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
    convert.restype = wintypes.BOOL
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD,
                                   wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.WriteFile.argtypes = (wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
    kernel.WriteFile.restype = wintypes.BOOL
    kernel.FlushFileBuffers.argtypes = (wintypes.HANDLE,)
    kernel.FlushFileBuffers.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.LocalFree.argtypes = (ctypes.c_void_p,)
    kernel.LocalFree.restype = ctypes.c_void_p

    descriptor = ctypes.c_void_p()
    if not convert("D:P(A;;FA;;;OW)", 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        # GENERIC_WRITE, no sharing, CREATE_NEW, FILE_ATTRIBUTE_NORMAL
        handle = kernel.CreateFileW(target, 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if content:
                written = wintypes.DWORD()
                buffer = ctypes.create_string_buffer(content)
                if not kernel.WriteFile(handle, buffer, len(content), ctypes.byref(written), None) \
                        or written.value != len(content):
                    raise OSError("Incomplete private file write")
            if not kernel.FlushFileBuffers(handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(handle)
    finally:
        kernel.LocalFree(descriptor)


def write_private_file_atomic(path: PathLike, content: bytes) -> None:
    """Atomically replace `path` with owner-only `content`."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(f"{target.name}.{secrets.token_hex(8)}.tmp")
    try:
        create_private_file(temp, content)
        os.replace(temp, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise


def ensure_private_dir(path: PathLike) -> Path:
    """Create a directory owned by the user (0700 on POSIX); refuses symlinks/junctions."""
    directory = Path(path)
    is_junction = getattr(os.path, "isjunction", lambda _p: False)
    if directory.is_symlink() or is_junction(str(directory)):
        raise PermissionError(f"Refusing symlink/junction directory: {directory}")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory
