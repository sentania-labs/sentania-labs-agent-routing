"""A throwaway Git repository holding copies of the real release sources."""
import os
import subprocess
from pathlib import Path

import package_release

REPO = Path(__file__).resolve().parent.parent
EXTRA = (".github/workflows/release.yml",)


def git(directory, *args):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@invalid",
           "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@invalid"}
    return subprocess.run(["git", "-C", str(directory), *args], check=True,
                          capture_output=True, env=env).stdout.decode().strip()


def commit(directory):
    git(directory, "add", "-A", "-f")
    git(directory, "commit", "-q", "-m", "fixture")
    return git(directory, "rev-parse", "HEAD")


def repository(directory):
    directory = Path(directory)
    directory.mkdir(parents=True)
    for name in (*package_release.SOURCES, *EXTRA):
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((REPO / name).read_bytes())
    git(directory, "init", "-q")
    return commit(directory)


if __name__ == "__main__":
    import sys
    print(repository(sys.argv[1]))
