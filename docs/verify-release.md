# Verifying a release

Optional: checks that a release tarball was built by this repository's release workflow from `main`, and that its
tag is the maintainer's.

## The tarball's provenance

Each release has a build provenance attestation of its tarball, attached as `labgate-vX.Y.Z.tar.gz.sigstore.json`.
Check it anywhere with the [GitHub CLI](https://cli.github.com/), pinned to the release workflow on `main`: without
`--signer-workflow` and `--source-ref`, `gh` accepts provenance made by any workflow in the repository, a branch's
too.

```sh
v=X.Y.Z
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz.sigstore.json
gh attestation verify labgate-v$v.tar.gz --bundle labgate-v$v.tar.gz.sigstore.json -R sethkor/labgate \
  --signer-workflow sethkor/labgate/.github/workflows/release.yml --source-ref refs/heads/main
```

## The signed tag

The release's tag is signed with the maintainer's SSH key: `git verify-tag vX.Y.Z` in a clone, against a copy of
the key you keep yourself ([CONTRIBUTING.md](../CONTRIBUTING.md), "Releasing").
