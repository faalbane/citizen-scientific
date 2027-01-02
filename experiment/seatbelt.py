"""Helpers for looking at Seatbelt on a real Mac."""
import ctypes
import os

lib = ctypes.CDLL("/usr/lib/libsandbox.1.dylib", use_errno=True)
lib.sandbox_init.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]
lib.sandbox_init.restype = ctypes.c_int
libc = ctypes.CDLL(None, use_errno=True)
libc.sandbox_check.restype = ctypes.c_int
libc.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]


def confine(profile):
    error = ctypes.c_char_p()
    ctypes.set_errno(0)
    if lib.sandbox_init(profile.encode(), 0, ctypes.byref(error)) == 0:
        return None
    return f"errno {ctypes.get_errno()}: {(error.value or b'?').decode(errors='replace').strip()[:300]}"


def check(operation, pid=None):
    """0 if allowed, 1 if denied, -1 if there is no such operation."""
    ctypes.set_errno(0)
    return libc.sandbox_check(os.getpid() if pid is None else pid, operation.encode(), 0)


def strings(image, sections=((b"__TEXT", b"__cstring"), (b"__TEXT", b"__const"), (b"__DATA_CONST", b"__const"), (b"__DATA", b"__data"))):
    libc._dyld_get_image_name.restype = ctypes.c_char_p
    libc._dyld_get_image_header.restype = ctypes.c_void_p
    libc.getsectiondata.restype = ctypes.c_void_p
    libc.getsectiondata.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_ulong)]
    found = []
    for index in range(libc._dyld_image_count()):
        name = libc._dyld_get_image_name(index)
        if name.endswith(image):
            header = libc._dyld_get_image_header(index)
            for segment, section in sections:
                size = ctypes.c_ulong()
                data = libc.getsectiondata(header, segment, section, ctypes.byref(size))
                print("section", name.decode(), segment.decode(), section.decode(), size.value)
                if data:
                    found += ctypes.string_at(data, size.value).split(b"\0")
    return found
