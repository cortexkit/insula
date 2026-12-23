import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_paths", ROOT / "scripts/release-paths.py")
PATHS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PATHS)


def flags(text: str) -> list[str]:
    header, value = text.splitlines()
    assert header == "[target.some-target]"
    return json.loads(value.removeprefix("rustflags = "))


class ReleasePathsTests(unittest.TestCase):
    def test_config_renames_the_checkout_and_cargo_home(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "checkout"
            # Cargo's folder can lie inside the checkout and may not exist yet.
            home = root / "cargo-home"
            renames = PATHS.folders(root, "/toolchain", {"CARGO_HOME": str(home)})
            written = flags(PATHS.config("some-target", renames))
        self.assertIn(f"--remap-path-prefix={root}=/insula", written)
        self.assertTrue(any(flag.endswith("toolchain=/rust") for flag in written), written)
        self.assertEqual(written[-1], f"--remap-path-prefix={home}=/cargo".replace("\\", "/"))

    def test_windows_folders_are_found_with_either_separator(self):
        renames = {r"C:\Users\builder\.cargo": "/cargo", "C:/Users/builder/.cargo": "/cargo"}
        for text in (rb"x C:\Users\builder\.cargo\registry", b"x c:/users/builder/.cargo/registry"):
            with self.subTest(text=text):
                self.assertEqual(len(PATHS.remaining(text, renames)), 1)
        self.assertEqual(PATHS.remaining(b"/cargo/registry /insula/crates", renames), [])

    @unittest.skipUnless(os.name == "nt", "only Windows has 8.3 names")
    def test_windows_short_names_are_found(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "a long cargo folder"
            home.mkdir()
            short = PATHS.short_name(str(home))
            if short == str(home):
                self.skipTest("this volume has no 8.3 names")
            renames = PATHS.folders(Path(directory), directory, {"CARGO_HOME": str(home)})
            self.assertIn(short, PATHS.remaining(f"x {short}\\registry".encode(), renames))

    def test_only_windows_gets_the_static_runtime(self):
        static = '"-C", "target-feature=+crt-static"'
        self.assertIn(static, PATHS.config("aarch64-pc-windows-msvc", {}))
        self.assertNotIn(static, PATHS.config("aarch64-apple-darwin", {}))

    def test_backslashes_survive_the_configuration(self):
        text = PATHS.config("some-target", {r"C:\Users\builder\.cargo": "/cargo"})
        self.assertEqual(flags(text), [r"--remap-path-prefix=C:\Users\builder\.cargo=/cargo"])


if __name__ == "__main__":
    unittest.main()
