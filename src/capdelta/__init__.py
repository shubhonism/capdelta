"""capdelta: what can the new version of a dependency do that the old one couldn't?

Package code is only downloaded and parsed, never imported, installed or executed.
"""

import argparse
import ast
import hashlib
import io
import json
import re
import sys
import tarfile
import tomllib
import urllib.parse
import urllib.request
import zipfile
from collections import Counter

__version__ = "0.1.0"
MAX_ARCHIVE = 100 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
SKIP_DIRS = {"tests", "test", "docs", "examples", "benchmarks"}
NATIVE = (".so", ".pyd", ".dll", ".dylib")

# A trailing dot matches any attribute below that name.
RULES = {
    "network": (
        "socket.socket", "socket.create_connection", "socket.create_server",
        "socket.getaddrinfo", "socket.gethostbyname", "urllib.request.urlopen",
        "urllib.request.urlretrieve", "urllib.request.Request", "urllib.request.build_opener",
        "http.client.HTTPConnection", "http.client.HTTPSConnection", "ftplib.FTP*",
        "smtplib.SMTP*", "telnetlib.Telnet", "requests.get", "requests.post", "requests.put",
        "requests.patch", "requests.delete", "requests.head", "requests.request",
        "requests.Session", "httpx.get", "httpx.post", "httpx.request", "httpx.stream",
        "httpx.Client", "httpx.AsyncClient", "urllib3.request", "urllib3.PoolManager",
        "urllib3.ProxyManager", "aiohttp.ClientSession", "websockets.connect",
        "websockets.serve", "paramiko.SSHClient", "asyncio.open_connection",
        "asyncio.start_server",
    ),
    "subprocess": (
        "subprocess.", "os.system", "os.popen", "os.exec*", "os.spawn*", "os.posix_spawn*",
        "os.fork", "pty.spawn", "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
    ),
    "dynamic-code": ("eval", "exec", "compile", "runpy.", "code.interact"),
    "deserialization": (
        "pickle.load", "pickle.loads", "marshal.load", "marshal.loads",
        "dill.load", "dill.loads", "shelve.open",
    ),
    "environment": ("os.environ", "os.environ.", "os.getenv"),
    "file-delete": ("os.remove", "os.unlink", "os.rmdir", "shutil.rmtree"),
    "native-code": ("ctypes.", "cffi.", "mmap."),
}
# Importing these says nothing by itself, so only calls and attribute use count.


def _matches(name, pattern):
    if pattern.endswith((".", "*")):
        return name.startswith(pattern.rstrip("*"))
    return name == pattern


def _dotted(node, aliases):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([aliases.get(node.id, node.id), *reversed(parts)])


def scan_source(source):
    """Return [(capability, name, line)] for one Python source file."""
    tree = ast.parse(source)
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    found = set()

    def check(name, line, called):
        for capability, patterns in RULES.items():
            # Bare builtins like compile/exec only count when actually called.
            if not called and "." not in name:
                continue
            if any(_matches(name, p) for p in patterns):
                found.add((capability, name, line))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func, aliases)
            if not name:
                continue
            check(name, node.lineno, True)
            dynamic = not (node.args and isinstance(node.args[0], ast.Constant))
            if name in ("__import__", "importlib.import_module") and dynamic:
                found.add(("dynamic-code", name, node.lineno))
        elif isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load):
            name = _dotted(node, aliases)
            if name and any(_matches(name, p) for p in RULES["environment"]):
                check(name, node.lineno, False)
    return sorted(found, key=lambda f: (f[0], f[2], f[1]))


def _members(data, filename):
    """Yield (path, bytes) from a wheel or sdist. Nothing is written to disk."""
    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if not info.is_dir():
                    small = info.file_size <= MAX_FILE
                    yield info.filename, z.read(info) if small else None
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for info in t:
                if info.isfile():
                    small = info.size <= MAX_FILE
                    yield info.name, t.extractfile(info).read() if small else None


def scan_archive(data, filename):
    """Return ({capability: Counter{(file, name): n}}, [unscanned files])."""
    capabilities, unscanned = {}, []
    is_sdist = not filename.endswith(".whl")

    def add(capability, path, name):
        capabilities.setdefault(capability, Counter())[(path, name)] += 1

    for path, content in _members(data, filename):
        if is_sdist:
            path = path.partition("/")[2] or path  # drop the "pkg-1.0/" prefix
        directories = path.split("/")[:-1]
        if SKIP_DIRS.intersection(directories):
            continue
        if path.endswith(NATIVE):
            add("native-code", path, "compiled binary")
            continue
        if not path.endswith((".py", ".pth")):
            continue
        if content is None:
            unscanned.append(path)
            continue
        if path.endswith(".pth"):
            # .pth lines starting with "import" run on every interpreter start.
            if re.search(rb"^import[ \t]", content, re.M):
                add("startup-hook", path, "executable .pth")
            continue
        try:
            findings = scan_source(content)
        except (SyntaxError, ValueError, RecursionError):
            unscanned.append(path)
            continue
        if path == "setup.py":
            if b"cmdclass" in content:
                add("install-hook", path, "custom setup.py command")
            for capability, name, _ in findings:
                if capability in ("network", "subprocess", "dynamic-code"):
                    add("install-hook", path, name)
        for capability, name, _ in findings:
            add(capability, path, name)
    return capabilities, unscanned


def diff(old, new):
    """Capabilities whose use appeared or grew. 'new' means absent before."""
    changes = []
    for capability, uses in sorted(new.items()):
        before = old.get(capability, Counter())
        # Compare by call name so that moving code between files is not a change.
        old_names, new_names = Counter(), Counter()
        for (_, name), n in before.items():
            old_names[name] += n
        for (_, name), n in uses.items():
            new_names[name] += n
        added_names = new_names - old_names
        if added_names:
            where = sorted(
                f"{path}: {name}"
                for (path, name), n in uses.items()
                if name in added_names and n > before[(path, name)]
            )
            changes.append({"capability": capability, "new": not before, "where": where})
    return sorted(changes, key=lambda c: not c["new"])


def _get(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        raise ValueError(f"{url} is larger than {MAX_ARCHIVE} bytes")
    return data


def release_files(package, version):
    quote = urllib.parse.quote
    url = f"https://pypi.org/pypi/{quote(package, safe='')}/{quote(version, safe='')}/json"
    return json.loads(_get(url))["urls"]


def pick(old_files, new_files):
    """Choose the same kind of artifact for both versions."""
    def pure(files):
        return next((f for f in files if f["filename"].endswith("-none-any.whl")), None)

    def sdist(files):
        return next((f for f in files if f["packagetype"] == "sdist"), None)

    for chooser in (pure, sdist):
        old, new = chooser(old_files), chooser(new_files)
        if old and new:
            return old, new
    if not old_files or not new_files:
        raise ValueError("a version has no downloadable files")
    return old_files[0], new_files[0]


def fetch(file):
    data = _get(file["url"])
    if hashlib.sha256(data).hexdigest() != file["digests"]["sha256"]:
        raise ValueError(f"hash mismatch for {file['filename']}")
    return data


def compare(package, old_version, new_version):
    old_files = release_files(package, old_version)
    new_files = release_files(package, new_version)
    old, new = pick(old_files, new_files)
    old_caps, _ = scan_archive(fetch(old), old["filename"])
    new_caps, unscanned = scan_archive(fetch(new), new["filename"])
    notes = []
    had_wheel = any(f["filename"].endswith(".whl") for f in old_files)
    if had_wheel and not any(f["filename"].endswith(".whl") for f in new_files):
        notes.append("new version ships no wheel, so installing it runs build code")
    if old["packagetype"] != new["packagetype"]:
        notes.append("compared different artifact types; expect noise")
    if unscanned:
        notes.append(f"{len(unscanned)} file(s) not scanned: {', '.join(unscanned[:5])}")
    return {
        "package": package, "old": old_version, "new": new_version,
        "changes": diff(old_caps, new_caps), "notes": notes,
    }


def read_pins(path):
    """{name: version} from uv.lock, poetry.lock or a pinned requirements file."""
    # shortcut: one version per name; handle multi-version locks if users hit it.
    with open(path, "rb") as f:
        text = f.read().decode()
    normalise = lambda n: re.sub(r"[-_.]+", "-", n).lower()
    if path.endswith(".lock"):
        return {
            normalise(p["name"]): p["version"]
            for p in tomllib.loads(text).get("package", [])
            if "version" in p
        }
    pins = re.findall(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#\\]+)", text, re.M)
    return {normalise(name): version for name, version in pins}


def render(results, markdown=False):
    lines = []
    for r in results:
        head = f"{r['package']} {r['old']} -> {r['new']}"
        lines.append(f"### {head}" if markdown else head)
        if not r["changes"]:
            lines.append("  no new capability use found")
        for c in r["changes"]:
            label = "NEW " if c["new"] else "more"
            bullet = f"- **{label.strip()}** `{c['capability']}`" if markdown else f"  [{label}] {c['capability']}"
            lines.append(bullet)
            for where in c["where"][:8]:
                lines.append(f"  - `{where}`" if markdown else f"         {where}")
            if len(c["where"]) > 8:
                lines.append(f"         ... {len(c['where']) - 8} more")
        lines += [f"  note: {n}" for n in r["notes"]]
        lines.append("")
    return "\n".join(lines).rstrip()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="capdelta", description=__doc__.splitlines()[0])
    parser.add_argument("args", nargs="+", help="PACKAGE OLD NEW, or OLD_LOCKFILE NEW_LOCKFILE")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("--version", action="version", version=__version__)
    options = parser.parse_args(argv)

    if len(options.args) == 3:
        targets = [tuple(options.args)]
    elif len(options.args) == 2:
        old, new = read_pins(options.args[0]), read_pins(options.args[1])
        targets = [(n, old[n], v) for n, v in sorted(new.items()) if n in old and old[n] != v]
        added = sorted(set(new) - set(old))
        if added:
            print(f"added packages (not compared): {', '.join(added)}", file=sys.stderr)
    else:
        parser.error("expected PACKAGE OLD NEW or OLD_LOCKFILE NEW_LOCKFILE")

    results, failed = [], False
    for target in targets:
        try:
            results.append(compare(*target))
        except (OSError, ValueError, KeyError, zipfile.BadZipFile, tarfile.TarError) as error:
            failed = True
            print(f"error: {' '.join(target)}: {error}", file=sys.stderr)

    if options.format == "json":
        print(json.dumps(results, indent=2))
    else:
        print(render(results, options.format == "markdown") or "no version changes to compare")
    # 2: could not check something. 1: a capability appeared. 0: neither.
    if failed:
        return 2
    return 1 if any(c["new"] for r in results for c in r["changes"]) else 0


if __name__ == "__main__":
    sys.exit(main())
