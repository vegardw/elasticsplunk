"""The libraries bundled in bin/ are unchanged releases, with their licences.

Each library is bundled with its .dist-info folder from the release's wheel. Its RECORD lists every file with its
SHA-256, which lets these tests find edited, missing and leftover files. splunklib also needs the folder at run time:
binding.py reads the splunk-sdk version from it for the User-Agent of every request.
"""

import base64
import csv
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"

# Distribution name: (its .dist-info folder in bin/, the app's copy of its licence, the licence in the .dist-info)
BUNDLED = {
    "splunk-sdk": ("splunk_sdk-*.dist-info", "LICENSE_splunk-sdk-python.txt", "licenses/LICENSE"),
    "urllib3": ("urllib3-*.dist-info", "LICENSE_urllib3.txt", "licenses/LICENSE.txt"),
}


def record_problems(root, dist_info):
    """Compare a bundled distribution under root with its RECORD.

    Returns a list of problems: files changed, missing, not listed in RECORD, or listed outside root.
    """
    problems = []
    listed = set()
    with open(dist_info / "RECORD", newline="", encoding="utf-8") as record:
        for row in csv.reader(record):
            path, digest, size = row
            rel = pathlib.PurePosixPath(path)
            if rel.is_absolute() or ".." in rel.parts:
                problems.append(f"outside the bundle: {path}")
                continue
            listed.add(rel.as_posix())
            if not digest:
                continue  # RECORD lists itself without a hash
            file = root / rel
            if not file.is_file():
                problems.append(f"missing: {path}")
                continue
            algorithm, _, expected = digest.partition("=")
            if algorithm != "sha256":
                problems.append(f"not a SHA-256: {path}")
                continue
            data = file.read_bytes()
            actual = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            if actual != expected or str(len(data)) != size:
                problems.append(f"changed: {path}")
    for top in sorted({pathlib.PurePosixPath(p).parts[0] for p in listed}):
        for file in sorted((root / top).rglob("*")):
            rel = file.relative_to(root).as_posix()
            if file.is_file() and rel not in listed:
                problems.append(f"not in RECORD: {rel}")
    return problems


def bundled_dist_info(pattern):
    found = sorted(BIN.glob(pattern))
    if len(found) != 1:
        raise AssertionError(f"expected one {pattern} in bin/, found {[p.name for p in found]}")
    return found[0]


class BundledLibrariesTest(unittest.TestCase):

    def test_files_match_their_record(self):
        for name, (pattern, _, _) in BUNDLED.items():
            with self.subTest(name):
                self.assertEqual(record_problems(BIN, bundled_dist_info(pattern)), [])

    def test_licence_files_match_the_release(self):
        for name, (pattern, app_copy, licence) in BUNDLED.items():
            with self.subTest(name):
                release = (bundled_dist_info(pattern) / licence).read_bytes()
                self.assertEqual((ROOT / app_copy).read_bytes(), release)

    def test_libraries_load_from_bin_only(self):
        # -I -S: no user or site packages, so only bin/ can provide them.
        code = (
            "import importlib.metadata, json, sys\n"
            f"sys.path.insert(0, {str(BIN)!r})\n"
            "import splunklib.client, splunklib.searchcommands, urllib3\n"
            "print(json.dumps({\n"
            "    'files': [splunklib.client.__file__, splunklib.searchcommands.__file__, urllib3.__file__],\n"
            "    'versions': {n: importlib.metadata.version(n) for n in ('splunk-sdk', 'urllib3')},\n"
            "}))\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", code], capture_output=True, text=True, timeout=60
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        loaded = json.loads(result.stdout)
        for file in loaded["files"]:
            self.assertTrue(pathlib.Path(file).is_relative_to(BIN), file)
        for name, (pattern, _, _) in BUNDLED.items():
            with self.subTest(name):
                version = bundled_dist_info(pattern).name.removesuffix(".dist-info").split("-")[-1]
                self.assertEqual(loaded["versions"][name], version)


class RecordProblemsTest(unittest.TestCase):
    """record_problems on a made-up bundle."""

    def setUp(self):
        self.root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "a.py").write_text("A = 1\n")
        self.dist_info = self.root / "pkg-1.0.dist-info"
        self.dist_info.mkdir()
        self.write_record([("pkg/a.py", "A = 1\n")])

    def write_record(self, files, extra_rows=()):
        rows = []
        for path, text in files:
            data = text.encode()
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            rows.append([path, f"sha256={digest}", str(len(data))])
        rows += list(extra_rows)
        rows.append(["pkg-1.0.dist-info/RECORD", "", ""])
        with open(self.dist_info / "RECORD", "w", newline="", encoding="utf-8") as record:
            csv.writer(record).writerows(rows)

    def test_unchanged_bundle(self):
        self.assertEqual(record_problems(self.root, self.dist_info), [])

    def test_changed_file(self):
        (self.root / "pkg" / "a.py").write_text("A = 2\n")
        self.assertEqual(record_problems(self.root, self.dist_info), ["changed: pkg/a.py"])

    def test_missing_file(self):
        (self.root / "pkg" / "a.py").unlink()
        self.assertEqual(record_problems(self.root, self.dist_info), ["missing: pkg/a.py"])

    def test_file_not_in_record(self):
        (self.root / "pkg" / "left_over.py").write_text("")
        self.assertEqual(record_problems(self.root, self.dist_info), ["not in RECORD: pkg/left_over.py"])

    def test_path_outside_the_bundle(self):
        self.write_record([("pkg/a.py", "A = 1\n")], [["../outside.py", "sha256=x", "1"]])
        self.assertEqual(record_problems(self.root, self.dist_info), ["outside the bundle: ../outside.py"])

    def test_other_hash(self):
        self.write_record([], [["pkg/a.py", "md5=x", "6"]])
        self.assertEqual(record_problems(self.root, self.dist_info), ["not a SHA-256: pkg/a.py"])


if __name__ == "__main__":
    unittest.main()
