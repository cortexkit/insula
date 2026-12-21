#!/usr/bin/env python3
"""Reject Windows executables that require a separately installed Visual C++ runtime."""

import argparse
import io
from pathlib import Path
import re
import struct
import sys
import unittest


FORBIDDEN = re.compile(
    r"^(?:vcruntime|msvcp|msvcr[0-9]|concrt|vcomp|vccorlib|ucrtbased(?:\.dll)?\Z)",
    re.IGNORECASE,
)


class PEError(ValueError):
    pass


class PEImports:
    def __init__(self, data):
        self.data = data
        if len(data) < 64 or data[:2] != b"MZ":
            raise PEError("not a PE file (missing DOS header)")
        pe_offset = struct.unpack_from("<I", data, 60)[0]
        if pe_offset < 64 or pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise PEError("not a PE file (missing PE header)")
        section_count = struct.unpack_from("<H", data, pe_offset + 6)[0]
        optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
        optional_offset = pe_offset + 24
        section_offset = optional_offset + optional_size
        section_end = section_offset + section_count * 40
        if optional_size < 2 or section_end > len(data):
            raise PEError("truncated PE headers")

        magic = struct.unpack_from("<H", data, optional_offset)[0]
        if magic == 0x10B:  # PE32
            directory_offset, base_offset, base_format = 96, 28, "<I"
        elif magic == 0x20B:  # PE32+
            directory_offset, base_offset, base_format = 112, 24, "<Q"
        else:
            raise PEError("not a PE32 or PE32+ file")
        if optional_size < directory_offset:
            raise PEError("truncated optional header")

        self.image_base = struct.unpack_from(base_format, data, optional_offset + base_offset)[0]
        self.headers_size = struct.unpack_from("<I", data, optional_offset + 60)[0]
        if not section_end <= self.headers_size <= len(data):
            raise PEError("invalid size of PE headers")
        directory_count = struct.unpack_from("<I", data, optional_offset + directory_offset - 4)[0]
        if directory_offset + directory_count * 8 > optional_size:
            raise PEError("truncated data directories")
        self.directories = [
            struct.unpack_from("<II", data, optional_offset + directory_offset + i * 8)
            for i in range(directory_count)
        ]
        self.sections = [
            struct.unpack_from("<III", data, offset + 12)
            for offset in range(section_offset, section_end, 40)
        ]

    def file_span(self, rva, size):
        """Return the file offset and end of the backed region containing the RVA."""
        if 0 < rva < self.headers_size and rva + size <= self.headers_size:
            return rva, self.headers_size
        for section_rva, raw_size, raw_offset in self.sections:
            delta = rva - section_rva
            if 0 <= delta < raw_size and delta + size <= raw_size:
                offset = raw_offset + delta
                end = min(raw_offset + raw_size, len(self.data))
                if raw_offset >= self.headers_size and offset + size <= end:
                    return offset, end
        raise PEError(f"RVA {rva:#x} is not backed by {size} bytes in the file")

    def dll_name(self, rva):
        if rva <= 0:
            raise PEError("invalid DLL name address")
        offset, end = self.file_span(rva, 1)
        terminator = self.data.find(b"\0", offset, end)
        if terminator <= offset:
            raise PEError("empty or unterminated DLL name")
        try:
            return self.data[offset:terminator].decode("ascii")
        except UnicodeDecodeError as error:
            raise PEError("non-ASCII DLL name") from error

    def names(self, delay=False):
        index, width, name_offset = (13, 32, 4) if delay else (1, 20, 12)
        if index >= len(self.directories) or self.directories[index] == (0, 0):
            return []
        rva, size = self.directories[index]
        if rva == 0 or size < width:
            raise PEError(f"invalid import directory {index}")
        start, _ = self.file_span(rva, size)
        names = []
        for offset in range(start, start + size - width + 1, width):
            if not any(self.data[offset:offset + width]):
                return names
            name_rva = struct.unpack_from("<I", self.data, offset + name_offset)[0]
            if delay:
                attributes = struct.unpack_from("<I", self.data, offset)[0]
                if attributes == 0:
                    # Older delay descriptors store virtual addresses instead of RVAs.
                    name_rva -= self.image_base
                elif attributes != 1:
                    raise PEError("invalid delay import attributes")
            names.append(self.dll_name(name_rva))
        raise PEError(f"missing terminator in import directory {index}")


def check(data, stdout, stderr):
    try:
        pe = PEImports(data)
        imports = [("Direct", pe.names()), ("Delay-load", pe.names(delay=True))]
    except PEError as error:
        print(f"Cannot inspect imports: {error}", file=stderr)
        return 1
    failed = False
    for kind, names in imports:
        print(f"{kind} imports: {', '.join(names) or '(none)'}", file=stdout)
        for name in names:
            if FORBIDDEN.match(name):
                print(f"{kind} import requires the Visual C++ runtime: {name}", file=stderr)
                failed = True
    return int(failed)


def synthetic_pe(*, direct=None, delay=None, pe32=False):
    # One section backs both import directories and their DLL names.
    data = bytearray(0x400)
    pe_offset, raw_offset, section_rva = 0x80, 0x200, 0x1000
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, pe_offset)
    data[pe_offset:pe_offset + 4] = b"PE\0\0"
    directory_offset = 96 if pe32 else 112
    optional_size = directory_offset + 16 * 8
    struct.pack_into("<HHIIIHH", data, pe_offset + 4,
                     0x14C if pe32 else 0x8664, 1, 0, 0, 0, optional_size, 2)
    optional_offset = pe_offset + 24
    struct.pack_into("<H", data, optional_offset, 0x10B if pe32 else 0x20B)
    struct.pack_into("<I", data, optional_offset + 60, raw_offset)
    struct.pack_into("<I", data, optional_offset + directory_offset - 4, 16)
    struct.pack_into("<III", data, optional_offset + optional_size + 12,
                     section_rva, len(data) - raw_offset, raw_offset)

    for name, index, width, record, string, name_field in (
        (direct, 1, 20, 0x00, 0x100, 12),
        (delay, 13, 32, 0x60, 0x140, 4),
    ):
        if name is None:
            continue
        struct.pack_into("<II", data, optional_offset + directory_offset + 8 * index,
                         section_rva + record, 2 * width)
        if index == 13:
            struct.pack_into("<I", data, raw_offset + record, 1)
        struct.pack_into("<I", data, raw_offset + record + name_field, section_rva + string)
        encoded = name.encode("ascii") + b"\0"
        data[raw_offset + string:raw_offset + string + len(encoded)] = encoded
    return bytes(data)


class ImportGateTests(unittest.TestCase):
    def run_gate(self, data):
        stdout, stderr = io.StringIO(), io.StringIO()
        status = check(data, stdout, stderr)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_refuses_direct_runtime(self):
        for dll in ("VCRUNTIME140.dll", "MSVCP140.dll", "msvcr120.dll", "concrt140.dll",
                    "vcomp140.dll", "vccorlib140.dll", "ucrtbased.dll"):
            with self.subTest(dll=dll):
                status, _, error = self.run_gate(synthetic_pe(direct=dll))
                self.assertEqual(status, 1)
                self.assertIn(f"Direct import requires the Visual C++ runtime: {dll}", error)

    def test_refuses_delay_loaded_runtime(self):
        status, _, error = self.run_gate(synthetic_pe(direct="KERNEL32.dll", delay="VCRUNTIME140_1.dll"))
        self.assertEqual(status, 1, "delay-loaded Visual C++ runtime must fail the gate")
        self.assertIn("Delay-load import requires the Visual C++ runtime: VCRUNTIME140_1.dll", error)

    def test_passes_clean_pe32_and_pe32_plus(self):
        for pe32 in (False, True):
            with self.subTest(pe32=pe32):
                status, imports, error = self.run_gate(
                    synthetic_pe(direct="api-ms-win-crt-runtime-l1-1-0.dll", delay="ucrtbase.dll", pe32=pe32)
                )
                self.assertEqual(status, 0)
                self.assertIn("Direct imports: api-ms-win-crt-runtime-l1-1-0.dll", imports)
                self.assertIn("Delay-load imports: ucrtbase.dll", imports)
                self.assertEqual(error, "")

    def test_refuses_non_pe(self):
        status, _, error = self.run_gate(b"not a Windows executable")
        self.assertEqual(status, 1)
        self.assertIn("not a PE file", error)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("exe", nargs="?", type=Path, help="built Windows executable")
    mode.add_argument("--self-test", action="store_true", help="run the synthetic PE tests")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ImportGateTests)
        return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
    try:
        return check(args.exe.read_bytes(), sys.stdout, sys.stderr)
    except OSError as error:
        print(f"Cannot read {args.exe}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
