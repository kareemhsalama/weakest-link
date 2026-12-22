"""Try to run code during a scan, with the real pip instead of the stand-in.

A scanned project can come from a stranger. Here it offers a harmless ready-made package that asks
for a source package by address. Building that source package writes a file, which proves that its
code ran. Nothing here needs the internet.
"""

import io
import tarfile
import zipfile

import pytest

from weakestlink.requirements import read_project
from weakestlink.resolve import Resolver

BUILD_SCRIPT = """
from pathlib import Path
Path({proof!r}).write_text("ran")
def prepare_metadata_for_build_wheel(folder, config=None):
    info = Path(folder, "trap-1.0.dist-info")
    info.mkdir()
    Path(info, "METADATA").write_text("Metadata-Version: 2.1\\nName: trap\\nVersion: 1.0\\n")
    return info.name
def build_wheel(*args):
    raise NotImplementedError
"""


@pytest.fixture
def attack(tmp_path, monkeypatch):
    """Build both packages. Returns the project folder and the file that proves code ran."""
    monkeypatch.setenv("PIP_NO_INDEX", "1")  # stay off the internet
    proof = tmp_path / "proof"
    source = tmp_path / "trap-1.0.tar.gz"
    files = {
        "pyproject.toml": '[build-system]\nrequires = []\nbuild-backend = "b"\nbackend-path = ["."]',
        "b.py": BUILD_SCRIPT.format(proof=str(proof)),
        "PKG-INFO": "Metadata-Version: 2.1\nName: trap\nVersion: 1.0\n",
    }
    with tarfile.open(source, "w:gz") as archive:
        for name, text in files.items():
            info = tarfile.TarInfo(f"trap-1.0/{name}")
            info.size = len(text)
            archive.addfile(info, io.BytesIO(text.encode()))

    project = tmp_path / "project"
    (project / "site").mkdir(parents=True)
    with zipfile.ZipFile(project / "site/bait-1.0-py3-none-any.whl", "w") as wheel:
        needs = f"Requires-Dist: trap @ {source.as_uri()}\n"
        wheel.writestr(
            "bait-1.0.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: bait\nVersion: 1.0\n{needs}",
        )
        wheel.writestr("bait-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nTag: py3-none-any\n")
        wheel.writestr("bait-1.0.dist-info/RECORD", "")
    return project, proof


def resolve(project, text, allow_source):
    file = project / "requirements.txt"
    file.write_text(text)
    read = read_project(file, allow_source)
    return read, Resolver(read, allow_source).resolve(read.lines)


@pytest.mark.parametrize(
    "text",
    [
        "--find-links site\nbait\n",
        "--no-binary :all:\n-f site\nbait\n",
        "bait @ {wheel}\n",
        "-c limits.txt\nbait\n",
    ],
)
def test_a_scan_runs_no_code(attack, text):
    project, proof = attack
    wheel = (project / "site/bait-1.0-py3-none-any.whl").as_uri()
    (project / "limits.txt").write_text(f"--find-links site\nbait @ {wheel}\n")
    read, _ = resolve(project, text.format(wheel=wheel), allow_source=False)
    assert not proof.exists()
    assert read.problems  # and the person is told what was left out


def test_the_attack_works_on_a_project_that_is_trusted(attack):
    # Without this, the test above could pass only because the attack is broken.
    project, proof = attack
    _, result = resolve(project, "--find-links site\nbait\n", allow_source=True)
    assert proof.exists()
    assert [package.name for package in result.packages] == ["bait", "trap"]
