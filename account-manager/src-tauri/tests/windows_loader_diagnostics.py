"""Read session_ipc's real PE, then probe imports in its activation context.

No packages, registry changes, DLL replacement, or artifact publication. Run in
a separate process: DLL mapping/search and activation changes stay in this probe.
"""

import argparse
import ctypes
from ctypes import wintypes
from pathlib import Path
import platform
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET


class PE:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        assert self.data[:2] == b"MZ", "not a DOS executable"
        pe = self.u32(0x3C)
        assert self.data[pe:pe + 4] == b"PE\0\0", "not a PE executable"
        self.machine, count = struct.unpack_from("<HH", self.data, pe + 4)
        optional = pe + 24
        magic = self.u16(optional)
        assert magic in (0x10B, 0x20B), "unsupported PE optional header"
        self.wide = magic == 0x20B
        self.directories = optional + (112 if self.wide else 96)
        sections = optional + self.u16(pe + 20)
        self.sections = []
        for index in range(count):
            offset = sections + index * 40
            size, rva, raw_size, raw = struct.unpack_from("<IIII", self.data, offset + 8)
            self.sections.append((rva, max(size, raw_size), raw))

    def u16(self, offset):
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def offset(self, rva):
        for start, size, raw in self.sections:
            if start <= rva < start + size:
                return raw + rva - start
        raise ValueError(f"unmapped RVA {rva:#x}")

    def string(self, rva):
        offset = self.offset(rva)
        return self.data[offset:self.data.index(b"\0", offset)].decode("ascii")

    def imports(self):
        rva = self.u32(self.directories + 8)  # IMAGE_DIRECTORY_ENTRY_IMPORT
        if not rva:
            return []
        result = []
        descriptor = self.offset(rva)
        width = 8 if self.wide else 4
        ordinal_bit = 1 << (width * 8 - 1)
        while any(self.data[descriptor:descriptor + 20]):
            original, _, _, name, first = struct.unpack_from("<IIIII", self.data, descriptor)
            thunk = self.offset(original or first)
            symbols = []
            while value := int.from_bytes(self.data[thunk:thunk + width], "little"):
                symbols.append(value & 0xFFFF if value & ordinal_bit else self.string(value + 2))
                thunk += width
            result.append((self.string(name), symbols))
            descriptor += 20
        return result

    def manifest(self):
        rva = self.u32(self.directories + 16)  # IMAGE_DIRECTORY_ENTRY_RESOURCE
        if not rva:
            return None
        base = self.offset(rva)

        def entries(relative):
            directory = base + relative
            count = self.u16(directory + 12) + self.u16(directory + 14)
            return [struct.unpack_from("<II", self.data, directory + 16 + i * 8)
                    for i in range(count)]

        for kind, types in entries(0):
            if kind != 24:  # RT_MANIFEST
                continue
            for resource_id, languages in entries(types & 0x7FFFFFFF):
                if resource_id != 1:  # CREATEPROCESS_MANIFEST_RESOURCE_ID
                    continue
                _, leaf = entries(languages & 0x7FFFFFFF)[0]
                data_rva, size = struct.unpack_from("<II", self.data, base + leaf)
                offset = self.offset(data_rva)
                return self.data[offset:offset + size]
        return None


def probe_imports(executable, manifest):
    """Report exact missing name/ordinal + importing module + resolved DLL.

    DONT_RESOLVE_DLL_REFERENCES maps exports without calling DLL entrypoints.
    Walk normal imports recursively; delay imports cannot cause this pre-main
    loader failure. --list below remains the authoritative real loader check.
    """
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    class ACTCTX(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                    ("lpSource", wintypes.LPCWSTR), ("wProcessorArchitecture", wintypes.WORD),
                    ("wLangId", wintypes.WORD), ("lpAssemblyDirectory", wintypes.LPCWSTR),
                    ("lpResourceName", ctypes.c_void_p), ("lpApplicationName", wintypes.LPCWSTR),
                    ("hModule", wintypes.HMODULE)]

    signatures = {
        "CreateActCtxW": ([ctypes.POINTER(ACTCTX)], wintypes.HANDLE),
        "ActivateActCtx": ([wintypes.HANDLE, ctypes.POINTER(ctypes.c_size_t)], wintypes.BOOL),
        "DeactivateActCtx": ([wintypes.DWORD, ctypes.c_size_t], wintypes.BOOL),
        "ReleaseActCtx": ([wintypes.HANDLE], None),
        "SetDllDirectoryW": ([wintypes.LPCWSTR], wintypes.BOOL),
        "LoadLibraryExW": ([wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD], wintypes.HMODULE),
        "GetProcAddress": ([wintypes.HMODULE, ctypes.c_void_p], ctypes.c_void_p),
        "GetModuleFileNameW": ([wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD], wintypes.DWORD),
        "FreeLibrary": ([wintypes.HMODULE], wintypes.BOOL),
    }
    for name, (args, result) in signatures.items():
        function = getattr(kernel, name)
        function.argtypes, function.restype = args, result

    context = None
    cookie = ctypes.c_size_t()
    if manifest is not None:
        settings = ACTCTX()
        settings.cbSize, settings.dwFlags = ctypes.sizeof(ACTCTX), 0x008
        settings.lpSource, settings.lpResourceName = str(executable), 1
        context = kernel.CreateActCtxW(ctypes.byref(settings))
        if context == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel.ActivateActCtx(context, ctypes.byref(cookie)):
            raise ctypes.WinError(ctypes.get_last_error())

    kernel.SetDllDirectoryW(str(executable.parent))
    pending, visited, handles = [executable], set(), []
    try:
        while pending:
            importer = pending.pop()
            key = str(importer).lower()
            if key in visited:
                continue
            visited.add(key)
            for module, symbols in PE(importer).imports():
                local = executable.parent / module
                handle = kernel.LoadLibraryExW(str(local) if local.exists() else module, None, 1)
                if not handle:
                    print(f"UNRESOLVED MODULE: {importer} -> {module}: "
                          f"{ctypes.WinError(ctypes.get_last_error())}", flush=True)
                    continue
                handles.append(handle)
                path = ctypes.create_unicode_buffer(32768)
                if not kernel.GetModuleFileNameW(handle, path, len(path)):
                    raise ctypes.WinError(ctypes.get_last_error())
                if str(Path(path.value)).lower() not in visited:
                    print(f"RESOLVED: {module} -> {path.value}", flush=True)
                    pending.append(Path(path.value))
                for symbol in symbols:
                    name = ctypes.create_string_buffer(symbol.encode()) if isinstance(symbol, str) else None
                    address = ctypes.cast(name, ctypes.c_void_p) if name is not None else symbol
                    if not kernel.GetProcAddress(handle, address):
                        print(f"UNRESOLVED IMPORT: {importer} -> {module}!{symbol} "
                              f"in {path.value}: {ctypes.WinError(ctypes.get_last_error())}", flush=True)
    finally:
        for handle in reversed(handles):
            kernel.FreeLibrary(handle)
        kernel.SetDllDirectoryW(None)
        if context is not None:
            kernel.DeactivateActCtx(0, cookie)
            kernel.ReleaseActCtx(context)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--inspect-only", action="store_true", help="read PE without Windows or execution")
    args = parser.parse_args()
    executable = args.executable.resolve(strict=True)
    pe = PE(executable)
    print(f"PE: {executable}; machine={pe.machine:#x}; host={platform.platform()}", flush=True)
    for module, symbols in pe.imports():
        print(f"IMPORTS {module}: {', '.join(map(str, symbols))}", flush=True)
    manifest = pe.manifest()
    print("RT_MANIFEST #1: " + (manifest.decode("utf-8-sig") if manifest else "MISSING"), flush=True)
    if not args.inspect_only:
        if sys.platform != "win32":
            parser.error("Windows is required for import resolution and --list")
        try:
            probe_imports(executable, manifest)
        except (OSError, ValueError, AssertionError) as error:
            # Preserve the real loader result even if a system DLL cannot be
            # inspected (e.g. a bound import table or an invalid activation context).
            print(f"Import probe could not complete: {error}", flush=True)
        result = subprocess.run([str(executable), "--list"], timeout=60, check=False)
        print(f"Real loader --list exit: {result.returncode & 0xFFFFFFFF:#010x}", flush=True)
        if result.returncode:
            return 1
    assert manifest is not None, "session_ipc is missing embedded executable manifest #1"
    root = ET.fromstring(manifest)
    assert any(element.get("name") == "Microsoft.Windows.Common-Controls"
               and element.get("version") == "6.0.0.0"
               and element.get("publicKeyToken") == "6595b64144ccf1df"
               for element in root.iter()), "session_ipc does not request Common Controls v6"
    return 0


if __name__ == "__main__":
    sys.exit(main())
