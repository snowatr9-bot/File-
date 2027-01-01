"""Deliberately well- and badly-behaved engines that test the sandbox. NOT forensic engines."""
import os
import socket
import subprocess
import sys
import time

from snowfx.filelab.engine import FileEngine, Unsupported, finding


class Base(FileEngine):
    version = "test"

    def __init__(self):
        self.id = self.name = type(self).__name__


class Size(Base):
    def analyze(self, path):
        print("stray output must not corrupt the reply")
        with open(path, "rb") as fh:
            return [finding("size", "info", "Size", bytes=len(fh.read()))]


class Refuses(Base):
    def analyze(self, path):
        raise Unsupported("not this type")


class Raises(Base):
    def analyze(self, path):
        raise ValueError("secret detail")


class Sleeps(Base):
    def analyze(self, path):
        time.sleep(60)


class Spins(Base):
    def analyze(self, path):
        while True:
            pass


class Hog(Base):
    def analyze(self, path):
        return [bytearray(900 * 2**20)]


class Dies(Base):
    def analyze(self, path):
        os._exit(7)


class Forges(Base):
    def analyze(self, path):
        return [finding("x", "catastrophic", "bad severity")]


class Floods(Base):
    def analyze(self, path):
        return [finding("x", "info", "t", "A" * 3900) for _ in range(900)]


class Writes(Base):
    def analyze(self, path):
        with open(path, "ab") as fh:
            fh.write(b"tampered")
        return []


class Deletes(Base):
    def analyze(self, path):
        os.remove(path)
        return []


class Connects(Base):
    def analyze(self, path):
        socket.create_connection(("127.0.0.1", 9), 1)
        return []


class Spawns(Base):
    def analyze(self, path):
        subprocess.run([sys.executable, "-c", "pass"])
        return []


class Environment(Base):
    def analyze(self, path):
        return [finding("env", "info", "env", leaked="FILELAB_SECRET" in os.environ)]


class Integrity(Base):
    def analyze(self, path):
        import ctypes
        from ctypes import wintypes as w
        k, a = ctypes.WinDLL("kernel32"), ctypes.WinDLL("advapi32")
        k.GetCurrentProcess.restype = w.HANDLE
        a.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
        a.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
        a.GetSidSubAuthority.argtypes = [ctypes.c_void_p, w.DWORD]
        a.GetSidSubAuthority.restype = ctypes.POINTER(w.DWORD)
        token, size = w.HANDLE(), w.DWORD()
        a.OpenProcessToken(k.GetCurrentProcess(), 0x8, ctypes.byref(token))
        buf = ctypes.create_string_buffer(256)
        a.GetTokenInformation(token, 25, buf, 256, ctypes.byref(size))
        sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        return [finding("il", "info", "integrity", rid=a.GetSidSubAuthority(sid, 0)[0])]
