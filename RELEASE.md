# Release

**Publication is disabled** (`if: false` in `.github/workflows/release.yml`). This
repository has no remote yet, nothing has been released, and the hosted workflow has
never run.

## Assets

For tag `vX.Y.Z`: `agent-routing-vX.Y.Z.tar.gz`, `.tar.gz.sha256` and
`.tar.gz.sigstore.json`. The archive holds the six `routing/` modules and
`manifest.json`. No third-party dependencies, so no lock or wheel.

## Prerequisites before removing `if: false`

1. An approved private repository, protected `main` and `v*` tags, immutable releases on.
2. Environment `release`, restricted to version tags, with reviewers, holding secrets
   `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` and variable `COSIGN_PUBLIC_KEY`.
3. The receiver supports `agent-routing`, including a component with no dependency.
4. `tests/verify_offline.sh` passes, and the change is independently reviewed.

## Consumer trust

The receiver gets these from review, **outside the release**. Nothing downloaded may
supply them:

- SHA-256 of the public key (PEM, one trailing LF), key obtained independently
- SHA-256 of `release.yml` at the released commit
- tag, full commit, archive SHA-256, first-attempt run id

```sh
cosign verify-blob --offline --key cosign.pub --insecure-ignore-tlog=true \
  --new-bundle-format --bundle agent-routing-vX.Y.Z.tar.gz.sigstore.json \
  agent-routing-vX.Y.Z.tar.gz
```

A private-key signature proves neither workflow identity nor signing time.

## Evidence

```sh
python3 -B -m unittest discover
bash tests/verify_offline.sh
```

## Tested pair

Supervised integration needs **both** release pins independently verified. The table
lives in agent-lifecycle's `RELEASE.md`.
