"""Isolated reference verifier. Shares no code with the producer, on purpose.

Every expected value is a pin supplied by the caller, never read from the release.
Signature checks run only when --key is given and need cosign.
"""
import argparse
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

COMPONENT = "agent-routing"
SOURCES = {f"routing/{name}.py" for name in (
    "__init__", "__main__", "bindings", "cli", "commitments", "store")}
ALLOWED = SOURCES | {"manifest.json"}


class Rejected(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def show(source, commit, path):
    done = subprocess.run(["git", "--no-replace-objects", "-C", str(source),
                           "cat-file", "blob", f"{commit}:{path}"], capture_output=True)
    require(not done.returncode, f"source missing: {path}")
    return done.stdout


def check(data, tag, commit, digest, source):
    require(sha(data) == digest, "archive digest pin")
    tar_bytes = gzip.decompress(data)
    root = f"{COMPONENT}-{tag}"
    files, dirs = {}, set()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
        for item in tar:
            require((item.uid, item.gid, item.mtime, item.uname, item.gname)
                    == (0, 0, 0, "", ""), "noncanonical metadata")
            if item.isdir():
                require(item.mode == 0o755 and item.name not in dirs, "bad directory")
                dirs.add(item.name)
                continue
            name = item.name.removeprefix(root + "/")
            require(item.type == tarfile.REGTYPE and name != item.name
                    and name in ALLOWED and name not in files, "unexpected entry")
            require(item.mode == 0o644, "noncanonical mode")
            files[name] = tar.extractfile(item).read()
    require(files.keys() == ALLOWED, "incomplete archive")
    require(dirs == {root, f"{root}/routing"}, "unexpected directories")
    entries = [{"path": k, "size": len(v), "sha256": sha(v)}
               for k, v in sorted(files.items()) if k != "manifest.json"]
    try:
        manifest = json.loads(files["manifest.json"])
    except ValueError:
        raise Rejected("invalid manifest") from None
    require(manifest == {"name": COMPONENT, "version": tag, "commit": commit,
                         "files": entries}, "invalid manifest")
    for name in sorted(SOURCES):
        require(files[name] == show(source, commit, name), f"source mismatch: {name}")
    return files


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("archive")
    for flag in ("--tag", "--commit", "--sha256", "--source"):
        p.add_argument(flag, required=True)
    for flag in ("--key", "--key-sha256", "--bundle", "--workflow-sha256"):
        p.add_argument(flag)
    o = p.parse_args(argv)
    try:
        if o.key:
            require(sha(Path(o.key).read_bytes()) == o.key_sha256, "public key pin")
            require(o.bundle, "signature bundle missing")
            done = subprocess.run(
                ["cosign", "verify-blob", "--offline", "--key", o.key,
                 "--insecure-ignore-tlog=true", "--new-bundle-format",
                 "--bundle", o.bundle, o.archive], capture_output=True)
            require(not done.returncode, "signature")
        if o.workflow_sha256:
            workflow = show(o.source, o.commit, ".github/workflows/release.yml")
            require(sha(workflow) == o.workflow_sha256, "workflow pin")
        check(Path(o.archive).read_bytes(), o.tag, o.commit, o.sha256, o.source)
    except (Rejected, OSError, tarfile.TarError) as error:
        print(f"rejected: {error}", file=sys.stderr)
        return 1
    print("verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
