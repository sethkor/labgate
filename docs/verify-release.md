# Verifying a release

Optional: checks that a release tarball was built by this repository's release workflow from `main`, and that its
tag is the maintainer's.

## The tarball's provenance

Each release has a build provenance attestation of its tarball, attached as `labgate-vX.Y.Z.tar.gz.sigstore.json`.
Check it anywhere with the [GitHub CLI](https://cli.github.com/), using the command in the [README's "Upgrading and
checking a release"](../README.md#upgrading-and-checking-a-release). It pins the release workflow on `main`: without
`--signer-workflow` and `--source-ref`, `gh` accepts provenance made by any workflow in the repository, a branch's
too.

## The Claude Desktop extension

`labgate-vX.Y.Z.mcpb` is covered by the same bundle, in releases after 0.13.0. Use the same command with its name as the
file to check. The file itself isn't signed, so this check is the way to know where it came from.

## The signed tag

The release's tag is signed with the maintainer's SSH key. Check it against a copy of the key you got earlier and keep
yourself, never one read from the clone you're checking: a compromised repository would carry a matching key. Compare
its fingerprint with one you recorded before (`ssh-keygen -lf <key file>`). Put it in an allowed-signers file
(`ssh-keygen`'s format: `<name> namespaces="git" <public key>`), then in the clone:

```sh
git -c gpg.ssh.allowedSignersFile=<your copy> verify-tag vX.Y.Z
```

Without `gpg.ssh.allowedSignersFile` git can't check an SSH signature at all. More on the key:
[CONTRIBUTING.md](../CONTRIBUTING.md), "Releasing".
