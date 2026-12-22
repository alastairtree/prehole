"""Temporary: what each way to copy leaves in the clipboard of Windows."""

import base64
import ctypes
import os
import subprocess
import time
from ctypes import wintypes

SCRIPT = (
    "Add-Type -AssemblyName System.Windows.Forms;"
    "$t = [Windows.Forms.Clipboard]::GetText('UnicodeText');"
    "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t))"
)
CLIP = os.path.join(os.environ["SystemRoot"], "System32", "clip.exe")
TEXTS = {
    "a": "a", "word": "hello", "bush": "Bush hid the facts", "json": '{"a": 1}\n', "accent": "é",
    "emoji": "😀", "mixed": "é😀 “quoted”\nsecond line\n", "chinese": "中文字符测试", "chinese1": "中",
    "cyrillic": "Привет", "crlf": "a\r\nb", "tab": "a\tb", "ctrl": "a\x1bb", "big": "x" * 3_000_000,
    "bigcjk": "中文 ok\n" * 300_000, "lone": "a\ud800b", "u0a0d": "\u0a0d\u0d0a", "empty": "",
}


def read():
    out = subprocess.run(["powershell", "-NoProfile", "-STA", "-Command", SCRIPT], capture_output=True, timeout=60)
    return base64.b64decode(out.stdout).decode()


def clip(data):
    subprocess.run([CLIP], input=data, check=True, timeout=20)


def api(text):
    user, kernel = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GlobalAlloc.argtypes, kernel.GlobalAlloc.restype = [wintypes.UINT, ctypes.c_size_t], wintypes.HGLOBAL
    kernel.GlobalLock.argtypes, kernel.GlobalLock.restype = [wintypes.HGLOBAL], wintypes.LPVOID
    kernel.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    user.SetClipboardData.argtypes, user.SetClipboardData.restype = [wintypes.UINT, wintypes.HANDLE], wintypes.HANDLE
    user.OpenClipboard.argtypes = [wintypes.HWND]
    data = text.encode("utf-16-le", "replace") + b"\0\0"
    for _ in range(50):
        if user.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        raise OSError("busy")
    try:
        user.EmptyClipboard()
        handle = kernel.GlobalAlloc(2, len(data))
        ctypes.memmove(kernel.GlobalLock(handle), data, len(data))
        kernel.GlobalUnlock(handle)
        if not user.SetClipboardData(13, handle):
            raise OSError(ctypes.get_last_error())
    finally:
        user.CloseClipboard()


WAYS = {
    "bom": lambda t: clip(b"\xff\xfe" + t.encode("utf-16-le", "replace")),
    "nobom": lambda t: clip(t.encode("utf-16-le", "replace")),
    "api": api,
}
for name, text in TEXTS.items():
    want = text.encode("utf-16-le", "replace").decode("utf-16-le")
    for way, put in WAYS.items():
        try:
            began = time.monotonic()
            put(text)
            took = time.monotonic() - began
            got = read()
        except Exception as error:
            print(f"{name:9} {way:6} {type(error).__name__} {error}", flush=True)
            continue
        exact, lines = got == want, got.replace("\r\n", "\n") == want.replace("\r\n", "\n")
        said = "exact" if exact else "newlines differ" if lines else f"WRONG {ascii(got[:20])} ({len(got)} of {len(want)})"
        print(f"{name:9} {way:6} {said} {took * 1000:.0f} ms", flush=True)
