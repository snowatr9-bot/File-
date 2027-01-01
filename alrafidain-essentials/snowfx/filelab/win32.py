"""Windows worker launch: restricted token at LOW integrity, inside a Job Object before it runs.

Fails closed: if any step fails, no worker runs. This does NOT block network access or file reading.
"""
import ctypes
import os
import subprocess
import threading
from ctypes import wintypes as w

_LOCK = threading.Lock()


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR), ("lpTitle", w.LPWSTR),
                ("dwX", w.DWORD), ("dwY", w.DWORD), ("dwXSize", w.DWORD), ("dwYSize", w.DWORD),
                ("dwXCountChars", w.DWORD), ("dwYCountChars", w.DWORD), ("dwFillAttribute", w.DWORD),
                ("dwFlags", w.DWORD), ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", w.HANDLE), ("hStdOutput", w.HANDLE),
                ("hStdError", w.HANDLE)]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE), ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]


class BASIC(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]


class EXTENDED(ctypes.Structure):
    _fields_ = [("Basic", BASIC), ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", w.DWORD)]


def _dlls():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    P = ctypes.POINTER
    V, H, D, B = ctypes.c_void_p, w.HANDLE, w.DWORD, w.BOOL
    for dll, name, res, args in (
            (k, "GetCurrentProcess", H, []), (k, "CloseHandle", B, [H]), (k, "LocalFree", V, [V]),
            (k, "CreateJobObjectW", H, [V, w.LPCWSTR]), (k, "SetInformationJobObject", B, [H, ctypes.c_int, V, D]),
            (k, "AssignProcessToJobObject", B, [H, H]), (k, "TerminateJobObject", B, [H, w.UINT]),
            (k, "ResumeThread", D, [H]), (k, "TerminateProcess", B, [H, w.UINT]),
            (k, "WaitForSingleObject", D, [H, D]), (k, "GetExitCodeProcess", B, [H, P(D)]),
            (k, "InitializeProcThreadAttributeList", B, [V, D, D, P(ctypes.c_size_t)]),
            (k, "UpdateProcThreadAttribute", B, [V, D, ctypes.c_size_t, V, ctypes.c_size_t, V, V]),
            (k, "DeleteProcThreadAttributeList", None, [V]),
            (a, "OpenProcessToken", B, [H, D, P(H)]),
            (a, "CreateRestrictedToken", B, [H, D, D, V, D, V, D, V, P(H)]),
            (a, "ConvertStringSidToSidW", B, [w.LPCWSTR, P(V)]), (a, "GetLengthSid", D, [V]),
            (a, "SetTokenInformation", B, [H, ctypes.c_int, V, D]),
            (a, "CreateProcessAsUserW", B, [H, w.LPCWSTR, w.LPWSTR, V, V, B, D, V, w.LPCWSTR, V,
                                            P(PROCESS_INFORMATION)])):
        fn = getattr(dll, name)
        fn.restype, fn.argtypes = res, args
    return k, a


def _check(ok, what):
    if not ok:
        raise OSError(f"{what} failed (Windows error {ctypes.get_last_error()})")


def _low_token(k, a):
    base, token, sid = w.HANDLE(), w.HANDLE(), ctypes.c_void_p()
    _check(a.OpenProcessToken(k.GetCurrentProcess(), 0x0001 | 0x0002 | 0x0008 | 0x0080, ctypes.byref(base)),
           "OpenProcessToken")
    try:
        _check(a.CreateRestrictedToken(base, 0x1, 0, None, 0, None, 0, None, ctypes.byref(token)),
               "CreateRestrictedToken")
        try:
            _check(a.ConvertStringSidToSidW("S-1-16-4096", ctypes.byref(sid)), "ConvertStringSidToSid")
            label = SID_AND_ATTRIBUTES(sid, 0x20)
            _check(a.SetTokenInformation(token, 25, ctypes.byref(label),
                                         ctypes.sizeof(label) + a.GetLengthSid(sid)), "SetTokenInformation")
        except OSError:
            k.CloseHandle(token)
            raise
        finally:
            if sid:
                k.LocalFree(sid)
    finally:
        k.CloseHandle(base)
    return token


class Worker:
    def __init__(self, argv, env, cwd, memory_mb, cpu_s):
        import msvcrt
        k, a = _dlls()
        self._k = k
        self._job = self._process = self._thread = None
        self.stdin = self.stdout = None
        self._code = None
        token = None
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        nul = os.open(os.devnull, os.O_WRONLY)
        ours = [in_w, out_r]
        theirs = [in_r, out_w, nul]
        try:
            token = _low_token(k, a)
            self._job = k.CreateJobObjectW(None, None)
            _check(self._job, "CreateJobObject")
            info = EXTENDED()
            # kill on close | process memory | process CPU time | one process | die on unhandled exception
            info.Basic.LimitFlags = 0x2000 | 0x100 | 0x2 | 0x8 | 0x400
            info.Basic.ActiveProcessLimit = 1
            info.Basic.PerProcessUserTimeLimit = cpu_s * 10_000_000
            info.ProcessMemoryLimit = memory_mb * 2**20
            _check(k.SetInformationJobObject(self._job, 9, ctypes.byref(info), ctypes.sizeof(info)), "job limits")

            handles = (w.HANDLE * 3)(*[msvcrt.get_osfhandle(fd) for fd in theirs])
            size = ctypes.c_size_t()
            k.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
            attrs = ctypes.create_string_buffer(size.value)
            _check(k.InitializeProcThreadAttributeList(attrs, 1, 0, ctypes.byref(size)), "attribute list")
            try:
                _check(k.UpdateProcThreadAttribute(attrs, 0, 0x00020002, handles, ctypes.sizeof(handles),
                                                   None, None), "handle list")
                si = STARTUPINFOEXW()
                si.StartupInfo.cb = ctypes.sizeof(si)
                si.StartupInfo.dwFlags = 0x100              # use std handles
                si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError = handles
                si.lpAttributeList = ctypes.cast(attrs, ctypes.c_void_p)
                block = ctypes.create_unicode_buffer("".join(f"{n}={v}\0" for n, v in sorted(env.items())) + "\0")
                pi = PROCESS_INFORMATION()
                flags = 0x4 | 0x400 | 0x00080000 | 0x8          # suspended, unicode env, extended, detached (no console)
                with _LOCK:
                    try:
                        for fd in theirs:
                            os.set_handle_inheritable(msvcrt.get_osfhandle(fd), True)
                        ok = a.CreateProcessAsUserW(
                            token, argv[0], ctypes.create_unicode_buffer(subprocess.list2cmdline(argv)), None, None,
                            True, flags, block, cwd, ctypes.byref(si), ctypes.byref(pi))
                        _check(ok, "CreateProcessAsUser")
                    finally:
                        for fd in theirs:
                            os.set_handle_inheritable(msvcrt.get_osfhandle(fd), False)
            finally:
                k.DeleteProcThreadAttributeList(attrs)
            self._process, self._thread = pi.hProcess, pi.hThread
            _check(k.AssignProcessToJobObject(self._job, self._process), "AssignProcessToJobObject")
            _check(k.ResumeThread(self._thread) != 0xFFFFFFFF, "ResumeThread")
            self.stdin, self.stdout = os.fdopen(in_w, "wb"), os.fdopen(out_r, "rb")
            ours = []
        except BaseException:
            self.kill()
            self.close()
            raise
        finally:
            for fd in theirs + ours:
                os.close(fd)
            if token:
                k.CloseHandle(token)

    def poll(self):
        if self._code is None and self._process and self._k.WaitForSingleObject(self._process, 0) == 0:
            code = w.DWORD()
            self._k.GetExitCodeProcess(self._process, ctypes.byref(code))
            self._code = code.value
        return self._code

    def kill(self):
        if self._job:
            self._k.TerminateJobObject(self._job, 1)
        if self._process:
            self._k.TerminateProcess(self._process, 1)      # covers a failure before job assignment
            self._k.WaitForSingleObject(self._process, 10_000)

    def close(self):
        for stream in (self.stdin, self.stdout):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
        for attr in ("_thread", "_process", "_job"):
            handle = getattr(self, attr)
            if handle:
                self._k.CloseHandle(handle)
                setattr(self, attr, None)
