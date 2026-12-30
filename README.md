# capdelta

**What can the new version of your dependency do that the old one couldn't?**

`capdelta` downloads two releases from PyPI, parses them (never imports, installs
or runs them) and reports new use of the network, subprocesses, `eval`/`exec`,
deserialization, environment variables, file deletion, native code, install hooks
and `.pth` startup hooks. No dependencies, one file.

```sh
uvx --from git+https://github.com/shubhonism/capdelta capdelta requests 2.31.0 2.32.3
capdelta old/uv.lock uv.lock      # every upgraded package
```

Exit code `0`: nothing new. `1`: a capability appeared. `2`: something could not be checked.

## In CI

```yaml
on: pull_request
jobs:
  capdelta:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: shubhonism/capdelta@v0.1.0
        with: { lockfile: uv.lock }
```

## Limits

This is a review aid, not a malware detector. It is static analysis: code that
hides calls (`getattr(os, "sys" + "tem")`, encoded payloads) can get past it,
although an `eval`/`exec` used to run a payload is reported. Compiled binaries are
flagged but not inspected. Test, docs and example directories are skipped.
