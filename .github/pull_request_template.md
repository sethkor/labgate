## What and why

<!-- What this changes, and the issue it fixes (Fixes #N) -->

## Checklist

- [ ] One integration or change, with its tests and docs in the same pull request
- [ ] An existing `labgate.yaml` allows and refuses the same after an upgrade, or this has the upgrade step and notes
      (CONTRIBUTING.md, "Changes that affect an upgrade")
- [ ] CI passes: shellcheck, Python compile and lint, the tests (`tests/run.sh`), the install test, the site-data
      scan and zizmor
- [ ] `tools/scan-site-data.sh --history --allow tools/site-data-allow .` is clean, with your own denylist too
      (`tools/denylist.example`)
- [ ] No addresses, host names, MACs, keys, tokens or other personal details in the code, tests or this description
