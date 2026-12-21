"""Windows Named Pipe DACL (Owner-SID only) and kernel client PID/SID/image validation."""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass

import ntsecuritycon
import win32api
import win32con
import win32pipe
import win32security

from .errors import ClientIdentityError, PipeSecurityError

_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
_KERNEL32.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
_KERNEL32.GetNamedPipeClientProcessId.restype = wintypes.BOOL

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000


@dataclass(frozen=True)
class ClientIdentity:
    """Kernel-verified identity of a connected Named Pipe client."""

    pid: int
    sid: str
    executable_path: str


def get_current_owner_sid():
    """Return the PySID of the current Windows process owner."""
    h_proc = win32api.GetCurrentProcess()
    h_tok = win32security.OpenProcessToken(h_proc, win32con.TOKEN_QUERY)
    try:
        user_sid, _attrs = win32security.GetTokenInformation(h_tok, win32security.TokenUser)
        return user_sid
    finally:
        win32api.CloseHandle(h_tok)


def get_owner_sid_string() -> str:
    """Return string SID (e.g., S-1-5-21-...) of the current Windows user."""
    return win32security.ConvertSidToStringSid(get_current_owner_sid())


def default_pipe_name() -> str:
    """Return canonical Owner-SID-scoped local Named Pipe path."""
    return rf"\\.\pipe\arei-core-{get_owner_sid_string()}"


def build_owner_only_security_attributes() -> win32security.SECURITY_ATTRIBUTES:
    """Create SECURITY_ATTRIBUTES granting pipe access strictly to current Owner SID."""
    owner_sid = get_current_owner_sid()
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.Initialize()
    sd.SetSecurityDescriptorOwner(owner_sid, False)

    dacl = win32security.ACL()
    dacl.Initialize()
    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        ntsecuritycon.FILE_ALL_ACCESS,
        owner_sid,
    )
    sd.SetSecurityDescriptorDacl(1, dacl, 0)

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def inspect_handle_dacl_sids(handle: int) -> list[str]:
    """Return the list of allowed SID strings on a Windows kernel handle DACL."""
    sd = win32security.GetSecurityInfo(
        handle,
        win32security.SE_KERNEL_OBJECT,
        win32security.DACL_SECURITY_INFORMATION,
    )
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        return []
    sids: list[str] = []
    for idx in range(dacl.GetAceCount()):
        _header, _mask, sid = dacl.GetAce(idx)
        sids.append(win32security.ConvertSidToStringSid(sid))
    return sids


def create_secure_named_pipe(
    pipe_name: str,
    first_instance: bool = True,
    buffer_size: int = 65536,
) -> int:
    """Create a local Windows Named Pipe enforcing Owner-SID DACL and remote-client rejection."""
    if not pipe_name.startswith(r"\\.\pipe\\") and not pipe_name.startswith("\\\\.\\pipe\\"):
        raise PipeSecurityError("Named Pipe path must be strictly local (\\\\.\\pipe\\...).")

    open_mode = win32con.PIPE_ACCESS_DUPLEX if hasattr(win32con, "PIPE_ACCESS_DUPLEX") else win32pipe.PIPE_ACCESS_DUPLEX
    if first_instance:
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE

    pipe_mode = win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
    sa = build_owner_only_security_attributes()
    try:
        return win32pipe.CreateNamedPipe(
            pipe_name,
            open_mode,
            pipe_mode,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            buffer_size,
            buffer_size,
            0,
            sa,
        )
    except Exception as exc:
        raise PipeSecurityError(f"CreateNamedPipe failed: {type(exc).__name__}: {exc}") from exc


def get_pipe_client_pid(pipe_handle: int) -> int:
    """Query kernel-verified client PID via Win32 GetNamedPipeClientProcessId."""
    raw_handle = int(pipe_handle)
    client_pid = wintypes.ULONG(0)
    ok = _KERNEL32.GetNamedPipeClientProcessId(wintypes.HANDLE(raw_handle), ctypes.byref(client_pid))
    if not ok or client_pid.value == 0:
        err = ctypes.get_last_error()
        raise ClientIdentityError(f"GetNamedPipeClientProcessId failed (win32={err}).")
    return int(client_pid.value)


def _get_process_sid_and_image(pid: int) -> tuple[str, str]:
    try:
        h_proc = win32api.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    except Exception as exc:
        raise ClientIdentityError(f"OpenProcess denied for client PID {pid}: {type(exc).__name__}") from exc

    try:
        h_tok = win32security.OpenProcessToken(h_proc, win32con.TOKEN_QUERY)
        try:
            proc_sid, _ = win32security.GetTokenInformation(h_tok, win32security.TokenUser)
            sid_str = win32security.ConvertSidToStringSid(proc_sid)
        finally:
            win32api.CloseHandle(h_tok)
        exe_path = _query_full_process_image(int(h_proc))
        return sid_str, exe_path
    finally:
        win32api.CloseHandle(h_proc)


def _query_full_process_image(raw_proc_handle: int) -> str:
    buf_len = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(buf_len.value)
    ok = _KERNEL32.QueryFullProcessImageNameW(wintypes.HANDLE(raw_proc_handle), 0, buf, ctypes.byref(buf_len))
    if not ok:
        err = ctypes.get_last_error()
        raise ClientIdentityError(f"QueryFullProcessImageNameW failed (win32={err}).")
    return os.path.normpath(buf.value)


def verify_pipe_client_identity(
    pipe_handle: int,
    allowed_executable_paths: list[str] | tuple[str, ...] | None = None,
) -> ClientIdentity:
    """Verify pipe client PID, matching Owner SID, and optional executable allowlist."""
    pid = get_pipe_client_pid(pipe_handle)
    client_sid, exe_path = _get_process_sid_and_image(pid)
    expected_sid = get_owner_sid_string()
    if client_sid != expected_sid:
        raise ClientIdentityError("Client process Owner SID does not match Core Owner SID.")

    if allowed_executable_paths:
        norm_client = os.path.normcase(os.path.realpath(exe_path))
        allowed_norm = {os.path.normcase(os.path.realpath(p)) for p in allowed_executable_paths}
        if norm_client not in allowed_norm:
            raise ClientIdentityError(f"Client executable '{exe_path}' is not in the allowed client list.")

    return ClientIdentity(pid=pid, sid=client_sid, executable_path=exe_path)
