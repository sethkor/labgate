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

## The Docker image

The [Docker image](docker.md) has an attestation of its own, in releases after 0.15.1. The release notes give the
command, with the image's digest filled in. Sign in to `gh` first (`gh auth login`). As with the tarball, it needs both
`--signer-workflow` and `--source-ref`:

```sh
gh attestation verify oci://ghcr.io/sethkor/labgate@sha256:<digest> -R sethkor/labgate \
  --signer-workflow sethkor/labgate/.github/workflows/release.yml --source-ref refs/heads/main
```

Pin the image by that digest, as `compose.yaml` does: a tag can be moved to another image, a digest can't.

## The signed tag

The release's tag is signed with the maintainer's SSH key. Check it against a copy of the key you got earlier and keep
yourself, never one read from the clone you're checking: a compromised repository would carry a matching key. Up to
0.16.0 it's an Ed25519 key, a kind that's now deprecated; after that, it's an RSA one ([the
change](#the-release-key-changes-after-0160)). Compare its fingerprint with one you recorded before (`ssh-keygen -lf
<key file>`). Put it in an allowed-signers file (`ssh-keygen`'s format: `<name> namespaces="git" <public key>`), then
in the clone:

```sh
git -c gpg.ssh.allowedSignersFile=<your copy> verify-tag vX.Y.Z
```

### The release key changes after 0.16.0

0.16.0 is the last release signed with the old key. It also publishes the new one, so if you already trust the old key,
you can trust the new one:

| Releases | Key | Fingerprint |
|---|---|---|
| Up to 0.16.0 | Ed25519 | `SHA256:g3h1Npq9PHDH3sNmC6BG6YpNWYrIDVQVAZlWHiWKQyg` |
| After 0.16.0 | RSA, 4096 bits | `SHA256:RODf/tuslHLuv+njfk8QoHbvD4Z/CB5n6KYbOytbIzY` |

Take the new key from 0.16.0's signed tag, not from this page on GitHub. In your clone:

1. Check the tag `v0.16.0` against your copy of the old key, with the command above.
2. Run `git show v0.16.0:docs/verify-release.md`, and copy the `ssh-rsa` line it prints here into your allowed-signers file.
3. Keep the old line for as long as you check releases up to 0.16.0, then take it out.

The two lines, the old key's first:

```text
labgate-release namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILa6xBpg1/xyymQVt/FSCKfxk4ajOtKzuptJrqa6NJ+c
labgate-release namespaces="git" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDno4INC7ID3ohBfWb1mG2cszxOwO0yFWgNJuSWlW+Wy+wkC2wto3YYSrLtrM4XhMmTuQ5Op4S0p1IBWPtBfI7xWnAXbqWB7ZszzmAhswNcUTSZnTdjUzMqqh3gQTOi1HLR7gvMkp113Sfwa2MjWEWLEBHwsTa47w0Q98wQyNSLFtD7pCPLn40JqGtITBqoPVFlVGZnLq1YOMaaFULyZ1AqDRZlxHeNtgpiHfMppVvhnucJgj5DhdyJn9ChUJ7GswUbvyqI4EZd8Jo1xZKMtZtIPsCXpsXAJtSFz4E9OZSoqcQVWwikRYqCXgbafXsAmZ7z/6M7HVDwuyCyJXagWMbF1OltHGx95xj2XcRHMGJZrlEka8+9ljBjHhCz3sz3coL1+lFkvPN3I7ZT9OHCtiFRLlQRP+FdzSRJMA3qf+L8CDTiJnQZ+By36MEPCgBWArKylWZi32df2YIKyy1rtlsQ7ONAdUoET575N2mw5V/EL5nVs2hZp9ZmiFp66HJCDAKKrXgIseOnf0XgCrFPYqBTR9AqSbMmKVjF7/XIHPFcJHn1rCsfLQRpcjWSLL8FTellfN7iGEt98nyImCknkls7KU/9YgvmcdazBhDx4Z8Iv3JxexZ0oq3DVPbxHej2ygajAYYSLoPjxx0I6FVE7h88+YLW1+N8bKAiZ7Mv7hERFQ==
```

Why it changes: [post-quantum status](post-quantum.md).

### If git can't check it

Without `gpg.ssh.allowedSignersFile` git can't check an SSH signature at all. More on the key:
[CONTRIBUTING.md](../CONTRIBUTING.md), "Releasing".
