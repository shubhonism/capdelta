import io
import tarfile
import zipfile

from capdelta import diff, pick, read_pins, scan_archive, scan_source


def names(source):
    return {(c, n) for c, n, _ in scan_source(source)}


def wheel(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for path, content in files.items():
            z.writestr(path, content)
    return buffer.getvalue()


def test_aliases_are_resolved():
    assert ("subprocess", "subprocess.run") in names("import subprocess as sp\nsp.run(['id'])")
    assert ("subprocess", "os.system") in names("from os import system\nsystem('id')")
    assert ("network", "urllib.request.urlopen") in names("import urllib.request\nurllib.request.urlopen(u)")


def test_no_false_positive_for_lookalikes():
    assert names("import re\nre.compile('a')\nobj.eval(x)\nimportlib.import_module('json')") == set()


def test_exceptions_and_helpers_are_not_network():
    assert names("import http.client, urllib3\nraise http.client.HTTPException()\nurllib3.util.parse_url(u)") == set()


def test_environment_read_without_call():
    assert ("environment", "os.environ") in names("import os\nk = os.environ['AWS_KEY']")


def test_new_capability_is_flagged_and_moves_are_not():
    old, _ = scan_archive(wheel({"p/a.py": "import os\nos.getenv('X')"}), "p-1-py3-none-any.whl")
    new, _ = scan_archive(
        wheel({"p/b.py": "import os, socket\nos.getenv('X')\nsocket.socket()"}),
        "p-2-py3-none-any.whl",
    )
    assert [(c["capability"], c["new"]) for c in diff(old, new)] == [("network", True)]


def test_pth_binary_and_unparsable_files():
    caps, unscanned = scan_archive(
        wheel({"x.pth": "import os", "p/e.so": b"\0", "p/bad.py": "def ("}),
        "p-1-py3-none-any.whl",
    )
    assert set(caps) == {"startup-hook", "native-code"}
    assert unscanned == ["p/bad.py"]


def test_sdist_install_hook():
    source = b"import subprocess\nsubprocess.run(['curl'])"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as t:
        info = tarfile.TarInfo("p-1.0/setup.py")
        info.size = len(source)
        t.addfile(info, io.BytesIO(source))
    caps, _ = scan_archive(buffer.getvalue(), "p-1.0.tar.gz")
    assert "install-hook" in caps


def test_pick_compares_like_with_like():
    whl = {"filename": "p-1-py3-none-any.whl", "packagetype": "bdist_wheel"}
    sd = {"filename": "p-1.tar.gz", "packagetype": "sdist"}
    assert pick([whl, sd], [sd]) == (sd, sd)


def test_read_pins(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("Django_X[a]==1.0 ; python_version>'3'\n# c\nfoo>=2\n")
    lock = tmp_path / "uv.lock"
    lock.write_text('[[package]]\nname = "django-x"\nversion = "2.0"\n')
    assert read_pins(str(requirements)) == {"django-x": "1.0"}
    assert read_pins(str(lock)) == {"django-x": "2.0"}
