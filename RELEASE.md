# Release verification

Version tags on main trigger GitHub-hosted tests and packaging. The release
includes the archive, its SHA-256 checksum and a signed GitHub provenance
bundle covering both files. Releases do not install or start any service.

With a current GitHub CLI, set TAG to the release tag and COMMIT to the
reviewed full source revision. Run in an empty directory.

```bash
set -eu
repo=sentania-labs/sentania-labs-agent-routing
archive=agent-routing-$TAG.tar.gz
gh release download "$TAG" --repo "$repo"
for file in "$archive" "$archive.sha256"; do
  gh attestation verify "$file" --repo "$repo" --bundle "$archive.sigstore.json" \
    --source-ref "refs/tags/$TAG" --source-digest "$COMMIT" \
    --signer-workflow "$repo/.github/workflows/release.yml" --deny-self-hosted-runners
done
sha256sum --check --strict "$archive.sha256"
```

The separate offline Cosign test fixtures exercise private-key verification
with disposable keys. They do not verify these GitHub release attestations.
