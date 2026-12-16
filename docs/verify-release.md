# Verifying a release

Optional: checks that a release tarball was built by this repository's release workflow from `main`, and that its
tag is the maintainer's.

## The tarball's provenance

Each release has a build provenance attestation of its tarball, attached as `labgate-vX.Y.Z.tar.gz.sigstore.json`.
Check it anywhere with the [GitHub CLI](https://cli.github.com/), using the command in the
[README's Install section](../README.md#install). It pins the release workflow on `main`: without `--signer-workflow`
and `--source-ref`, `gh` accepts provenance made by any workflow in the repository, a branch's too.

## The signed tag

The release's tag is signed with the maintainer's SSH key. Keep your own copy of that key in an allowed-signers file
(`ssh-keygen`'s format, as in `.github/allowed_signers`: `<name> namespaces="git" <public key>`), then in a clone:

```sh
git -c gpg.ssh.allowedSignersFile=<your copy> verify-tag vX.Y.Z
```

Without `gpg.ssh.allowedSignersFile` git can't check an SSH signature at all. More on the key:
[CONTRIBUTING.md](../CONTRIBUTING.md), "Releasing".
