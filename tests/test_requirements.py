import pytest

from weakestlink.requirements import ProjectError, read_project


def read(folder, name="requirements.txt", **options):
    return read_project(folder / name, **options)


def test_lines_keep_their_text_and_place(write):
    folder = write({"requirements.txt": "# tools\nJinja2==2.10  # old\n\nrequests[socks] >= 2\n"})
    lines = read(folder).lines
    assert [(line.name, line.text, line.line) for line in lines] == [
        ("jinja2", "Jinja2==2.10", 2),
        ("requests", "requests[socks] >= 2", 4),
    ]


def test_included_files_are_read_once(write):
    folder = write(
        {
            "requirements.txt": "-r more/base.txt\n-c limits.txt\nflask\n",
            "more/base.txt": "jinja2\n-r ../requirements.txt\n",
            "limits.txt": "idna<3\n",
        }
    )
    project = read(folder)
    assert [(line.name, line.file.name) for line in project.lines] == [
        ("jinja2", "base.txt"),
        ("flask", "requirements.txt"),
    ]
    assert [line.text for line in project.constraints] == ["idna<3"]


def test_hashes_are_joined_and_dropped(write):
    folder = write(
        {"requirements.txt": "idna==3.7 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"}
    )
    project = read(folder)
    assert [line.text for line in project.lines] == ["idna==3.7"]
    assert project.uses_hashes


@pytest.mark.parametrize(
    "line",
    [
        "--no-binary :all:",
        "--no-binary=:all:",
        "--no-bin evil",  # pip accepts shortened options
        "--extra-index-url https://example.com/simple --no-binary :all:",  # hidden behind another
        "--pre --no-binary :all:",
    ],
)
def test_no_binary_never_reaches_pip(write, line):
    project = read(write({"requirements.txt": f"{line}\nevil==1.0\n"}))
    assert not any("binary" in option for option in project.options)
    assert project.trusted == []
    assert "Ignored --no-binary" in project.notes[0]


@pytest.mark.parametrize(
    "line",
    [
        "-e .",
        "./local",
        "git+https://example.com/a.git",
        "pkg @ https://example.com/pkg-1.0.tar.gz",
        "pkg @ file:///tmp/pkg-1.0-py3-none-any.whl",
        "--index-url https://example.com/${SECRET}",
        "pkg @ https://example.com/${SECRET}/pkg-1.0-py3-none-any.whl",
        "--config-settings a=b",
    ],
)
def test_risky_lines_need_permission(write, line):
    folder = write({"requirements.txt": f"{line}\n"})
    careful = read(folder)
    assert (careful.lines, careful.options, careful.trusted) == ([], [], [])
    assert "--allow-source" in careful.problems[0].reason
    trusting = read(folder, allow_source=True)
    assert trusting.problems == []


def test_places_to_download_from_are_kept(write):
    text = "-i https://example.com/simple --trusted-host example.com\n--find-links wheels\n"
    folder = write({"requirements.txt": text, "wheels/x": ""})
    project = read(folder)
    assert project.options == [
        "--index-url https://example.com/simple",
        "--trusted-host example.com",
        f"--find-links {folder.resolve() / 'wheels'}",
    ]
    assert project.uses_other_index


def test_lines_for_other_python_versions_are_reported(write):
    folder = write({"requirements.txt": 'jinja2==2.10; python_version < "3.8"\n'})
    project = read(folder, python="3.12")
    assert project.lines == []
    assert "Skipped jinja2" in project.notes[0]
    assert [line.name for line in read(folder, python="3.7").lines] == ["jinja2"]


def test_pyproject(write):
    folder = write(
        {
            "pyproject.toml": "[project]\ndependencies = [\n  'jinja2>=2.10',\n"
            '  "idna; python_version < \'3.0\'",\n  "???",\n]\n'
            "[project.optional-dependencies]\ndev = ['pytest']\n"
        }
    )
    project = read(folder, "pyproject.toml")
    assert [(line.text, line.line) for line in project.lines] == [("jinja2>=2.10", 3)]
    assert project.problems[0].subject == "???"
    assert "Optional packages weren't checked: dev." in project.notes


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[project]\ndynamic = ['dependencies']\n", "build script"),
        ("[tool.poetry.dependencies]\nflask = '^2'\n", "Poetry"),
        ("[project\n", "could not read"),
    ],
)
def test_unusable_pyproject_is_explained(write, text, message):
    folder = write({"pyproject.toml": text})
    with pytest.raises(ProjectError, match=message):
        read(folder, "pyproject.toml")


def test_missing_included_file_is_explained(write):
    with pytest.raises(ProjectError, match=r"could not read gone\.txt"):
        read(write({"requirements.txt": "-r gone.txt\n"}))
