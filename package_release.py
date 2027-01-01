"""Build the deterministic routing release archive from Git blobs.

Shipped bytes come from the named commit, never from the working tree.
"""
import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

COMPONENT = "agent-routing"
PACKAGE = "routing"
SOURCES = tuple(f"{PACKAGE}/{name}.py" for name in (
    "__init__", "__main__", "bindings", "cli", "commitments", "store"))
VERSION = re.compile(r"v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
COMMIT = re.compile(r"[0-9a-f]{40}")


class ReleaseError(Exception):
    pass


def git(source, *args):
    done = subprocess.run(["git", "--no-replace-objects", "-C", str(source), *args],
                          capture_output=True)
    if done.returncode:
        raise ReleaseError(f"git {args[0]} failed")
    return done.stdout


def blob(source, commit, path):
    entry = git(source, "ls-tree", commit, "--", path)
    if not entry.startswith((b"100644 blob ", b"100755 blob ")):
        raise ReleaseError(f"not a regular file at commit: {path}")
    return git(source, "cat-file", "blob", f"{commit}:{path}")


def collect(source, commit):
    tracked = git(source, "ls-tree", "-r", "--name-only", commit, "--", PACKAGE + "/")
    modules = {line for line in tracked.decode().splitlines() if line.endswith(".py")}
    if modules != set(SOURCES):
        raise ReleaseError("modules differ from the allowlist: "
                           + ", ".join(sorted(modules ^ set(SOURCES))))
    return {path: blob(source, commit, path) for path in SOURCES}


def archive(files, version, commit):
    entries = [{"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
               for path, data in sorted(files.items())]
    manifest = dict(name=COMPONENT, version=version, commit=commit, files=entries)
    members = dict(files)
    members["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    root = f"{COMPONENT}-{version}"
    everything = {root: None, f"{root}/{PACKAGE}": None}
    everything.update({f"{root}/{path}": data for path, data in members.items()})
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in sorted(everything.items()):
                # TarInfo defaults to uid/gid 0, empty owner names and mtime 0.
                info = tarfile.TarInfo(name)
                if data is None:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(info)
                else:
                    info.mode, info.size = 0o644, len(data)
                    tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def build(source, version, commit, out):
    if not VERSION.fullmatch(version) or not COMMIT.fullmatch(commit):
        raise ReleaseError("version must be vX.Y.Z and commit a full object id")
    data = archive(collect(source, commit), version, commit)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{COMPONENT}-{version}.tar.gz"
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (out / (path.name + ".sha256")).write_bytes(f"{digest}  {path.name}\n".encode())
    return path


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--version", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--source", default=str(Path(__file__).resolve().parent))
    options = p.parse_args(argv)
    try:
        print(build(options.source, options.version, options.commit, options.out))
    except (ReleaseError, OSError) as error:
        print(f"release refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
