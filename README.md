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

## Example

```text
$ capdelta litellm 1.115.1 1.116.0
litellm 1.115.1 -> 1.116.0
  [more] file-delete
         litellm/proxy/prometheus_cleanup.py: shutil.rmtree
  [more] network
         litellm/llms/zoom_ai/realtime/handler.py: websockets.connect
  [more] subprocess
         litellm/llms/claude_subscription.py: asyncio.create_subprocess_exec
         litellm/llms/claude_subscription.py: subprocess.run
  (environment section trimmed)
```

`more` means the package already used that capability and now uses it in new places;
`NEW` means it never did before. Across the latest upgrades of 60 popular packages,
54 printed nothing at all.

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
