import ast
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import package_release as release

from . import release_check
from .release_fixtures import REPO, commit, repository

TAG = "v0.1.0"


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.source = self.temp / "source"
        self.commit = repository(self.source)

    def build(self, out="out"):
        return release.build(self.source, TAG, self.commit, self.temp / out)

    def check(self, data, **pins):
        pins = {"tag": TAG, "commit": self.commit,
                "digest": hashlib.sha256(data).hexdigest(), "source": self.source, **pins}
        return release_check.check(data, **pins)

    def rejects(self, reason, data, **pins):
        with self.assertRaisesRegex(release_check.Rejected, reason):
            self.check(data, **pins)


class ProducerTest(Fixture):
    def test_repeat_builds_are_identical_and_verify(self):
        first = self.build("a")
        os.utime(self.source / release.SOURCES[0], (1, 1))
        (self.source / release.SOURCES[0]).write_text("dirty\n")
        second = self.build("b")
        self.assertEqual(first.read_bytes(), second.read_bytes())
        digest = hashlib.sha256(first.read_bytes()).hexdigest()
        self.assertEqual(Path(f"{first}.sha256").read_bytes(),
                         f"{digest}  {first.name}\n".encode())
        self.assertEqual(len(self.check(first.read_bytes())), len(release.SOURCES) + 1)

    def test_ustar_headers(self):
        raw = self.build().read_bytes()
        self.assertEqual(raw[4:8], bytes(4))
        self.assertEqual(gzip.decompress(raw)[257:265], b"ustar\x0000")

    def test_unpacked_package_runs_without_third_party_code(self):
        with tarfile.open(self.build(), "r:gz") as tar:
            for item in tar:
                target = self.temp / "unpacked" / item.name
                if item.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.write_bytes(tar.extractfile(item).read())
        root = self.temp / "unpacked" / f"{release.COMPONENT}-{TAG}"
        for name in release.SOURCES:
            for node in ast.walk(ast.parse((root / name).read_bytes())):
                if isinstance(node, ast.Import):
                    imported = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    imported = [node.module]
                else:
                    continue
                for module in imported:
                    self.assertIn(module.split(".")[0], sys.stdlib_module_names, name)
        # -S drops site-packages.
        subprocess.run([sys.executable, "-S", "-B", "-m", "routing", "--help"], cwd=root,
                       check=True, capture_output=True,
                       env={**os.environ, "PYTHONPATH": str(root)})

    def test_allowlist_matches_the_real_package(self):
        # The fixtures copy only listed files, so they cannot notice a stale list.
        found = {p.relative_to(REPO).as_posix() for p in (REPO / release.PACKAGE).rglob("*.py")}
        self.assertEqual(found, set(release.SOURCES))
        self.assertEqual(len(found), 6)

    def test_each_missing_module(self):
        for name in release.SOURCES:
            with self.subTest(name):
                target = self.source / name
                original = target.read_bytes()
                target.unlink()
                self.commit = commit(self.source)
                with self.assertRaisesRegex(release.ReleaseError, f"allowlist: {name}"):
                    self.build()
                target.write_bytes(original)

    def test_nested_extra_module(self):
        extra = self.source / "routing/nested/extra.py"
        extra.parent.mkdir()
        extra.write_text("")
        self.commit = commit(self.source)
        with self.assertRaisesRegex(release.ReleaseError, "allowlist"):
            self.build()

    def test_unlisted_module_symlink_and_bad_version(self):
        with self.assertRaises(release.ReleaseError):
            release.build(self.source, "v1", self.commit, self.temp / "bad")
        (self.source / "routing/new.py").write_text("")
        self.commit = commit(self.source)
        with self.assertRaisesRegex(release.ReleaseError, "allowlist"):
            self.build()
        (self.source / "routing/new.py").unlink()
        (self.source / "routing/cli.py").unlink()
        (self.source / "routing/cli.py").symlink_to("store.py")
        self.commit = commit(self.source)
        with self.assertRaisesRegex(release.ReleaseError, "regular file"):
            self.build()


class RejectionTest(Fixture):
    def test_altered_payload_and_stale_pins(self):
        data = self.build().read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        self.rejects("digest pin", data + b"x", digest=digest)
        self.rejects("digest pin", data, digest="0" * 64)
        self.rejects("unexpected entry", data, tag="v0.0.9")
        self.rejects("invalid manifest", data, commit="0" * 40)

    def test_missing_extra_and_altered_modules(self):
        # Each forgery has a consistent manifest and digest pin.
        files = release.collect(self.source, self.commit)

        def forge(members):
            return release.archive(members, TAG, self.commit)

        self.check(forge(files))
        self.rejects("unexpected entry", forge({**files, "routing/extra.py": b""}))
        for name in release.SOURCES:
            with self.subTest(name):
                self.rejects("incomplete archive",
                             forge({k: v for k, v in files.items() if k != name}))
                self.rejects(f"source mismatch: {name}",
                             forge({**files, name: files[name] + b"# altered\n"}))

    def test_incorrect_source_bytes(self):
        data = self.build().read_bytes()
        (self.source / "routing/cli.py").write_text("changed\n")
        changed = commit(self.source)
        forged = release.archive(release.collect(self.source, self.commit), TAG, changed)
        self.rejects("source mismatch", forged, commit=changed)
        self.check(data)

    def test_invalid_manifests(self):
        good = self.build().read_bytes()
        for replacement in (b"{", b"{}\n"):
            out = io.BytesIO()
            with tarfile.open(fileobj=io.BytesIO(good), mode="r:gz") as old, \
                    tarfile.open(fileobj=out, mode="w:gz", format=tarfile.USTAR_FORMAT) as new:
                for item in old:
                    body = old.extractfile(item).read() if item.isreg() else None
                    if item.name.endswith("/manifest.json"):
                        body = replacement
                        item.size = len(body)
                    new.addfile(item, None if body is None else io.BytesIO(body))
            self.rejects("invalid manifest", out.getvalue())


if __name__ == "__main__":
    unittest.main()
