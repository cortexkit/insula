#!/usr/bin/env python3
"""Keep the build computer's folder names out of the released program.

Rust stores source paths in a program for its panic messages. They would name
the folders of the computer that built it, and two builds of one commit in
different folders would differ.

    release-paths.py config <target>       print the release's Cargo configuration
    release-paths.py check <program>...    refuse a program that still contains one
"""

import json
import os
from pathlib import Path
import subprocess
import sys


def short_name(path: str) -> str:
    """Return the old 8.3 form of a Windows path; some build tools write that one."""
    if os.name != "nt":
        return path
    import ctypes

    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetShortPathNameW(path, buffer, len(buffer))
    # 0 means that the folder doesn't exist, so no compiler can have seen it.
    return buffer.value if length else path


def folders(root: Path, sysroot: str, environment: dict[str, str]) -> dict[str, str]:
    """Return each build folder, as given, with links resolved and shortened, and its new name.

    The compiler's own folder appears if its library sources are installed there.
    """
    cargo_home = Path(environment.get("CARGO_HOME") or Path.home() / ".cargo")
    found = {}
    for folder, name in ((root, "/insula"), (cargo_home, "/cargo"), (sysroot, "/rust")):
        given, resolved = os.path.abspath(folder), os.path.realpath(folder)
        for path in (given, resolved, short_name(given), short_name(resolved)):
            # Compilers on Windows write either separator.
            found[path] = name
            found[path.replace("\\", "/")] = name
    return found


def config(target: str, renames: dict[str, str]) -> str:
    # The RUSTFLAGS variable would replace this whole list, so every flag of a release
    # is here. rustc uses the last prefix that matches, so a folder inside another one
    # comes later.
    flags = [f"--remap-path-prefix={folder}={renames[folder]}" for folder in sorted(renames, key=len)]
    if target.endswith("-windows-msvc"):
        # Without it the program needs Microsoft's runtime installed.
        flags += ["-C", "target-feature=+crt-static"]
    return f"[target.{target}]\nrustflags = {json.dumps(flags)}\n"


def remaining(program: bytes, renames: dict[str, str]) -> list[str]:
    """Return the build folders that `program` still contains."""
    lowered = program.lower()
    return [folder for folder in renames if folder.lower().encode() in lowered]


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] not in ("config", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True)
    renames = folders(Path(), sysroot.stdout.strip(), dict(os.environ))
    if sys.argv[1] == "config":
        print(config(sys.argv[2], renames), end="")
        return 0
    refused = 0
    for program in sys.argv[2:]:
        left = remaining(Path(program).read_bytes(), renames)
        if left:
            print(f"REFUSING: {program} contains build folders: {', '.join(left)}", file=sys.stderr)
            refused = 1
        else:
            print(f"no build folder in {program}")
    return refused


if __name__ == "__main__":
    raise SystemExit(main())
