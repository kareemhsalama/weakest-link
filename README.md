# Weakest Link

Most scanners tell you what is wrong with your Python project's packages. Weakest Link tells you which lines to change, and tests the change before suggesting it.

The example project in this repository has 25 known vulnerabilities. Two edits clear them all:

```
25 vulnerabilities in 4 of 7 packages.
None of them are on the list of flaws known to be used by attackers.
Checked for Python 3.13: the versions that pip would install today from requirements.txt. What you
have installed may be older. If your project uses another Python version, add --python 3.X.

What to do: change these 2 lines and all 25 go away.

1. Edit and save these lines:

   requirements.txt, line 2 (clears 6, big jump from 2.10)
   - jinja2==2.10
   + jinja2==3.1.6

   requirements.txt, line 3 (clears 19)
   - requests==2.19.1
   + requests==2.33.0

2. Turn on your project's own virtual environment, not the one that Weakest Link runs in. Then
install the new versions:
   python -m pip install --upgrade --upgrade-strategy eager -r ./examples/vulnerable/requirements.txt

Tested: these changes were made on a copy and scanned again. 0 known vulnerabilities left.
Not tested: whether your own code works with them. Run your app and its tests afterwards. Read the
release notes of jinja2 first. Such a jump often changes how a package is used.
```

The most urgent packages follow, each with what an attacker could do. Your files are never changed.

It also copes with bigger projects. [A real example](docs/real-example.md) shows its plan for an older public project, and what broke when it was applied.

## Try it

You need Python 3.10 or later. From this folder:

```sh
pipx install .
weakestlink examples/vulnerable
```

[pipx](https://pipx.pypa.io) gives a tool its own virtual environment, which is a private set of packages. That matters here: if Weakest Link shared an environment with your project, installing your project's packages could break it.

## Commands

| Command | What it does |
| --- | --- |
| `weakestlink PATH` | Scans a project folder, a requirements file or a `pyproject.toml` |
| `weakestlink explain CVE-2019-10906 PATH` | Explains one flaw to someone new to security. A package name works too |
| `weakestlink projects FOLDER` | Scans every project in a folder and makes one list of upgrades |

Useful options for a scan:

| Option | What it does |
| --- | --- |
| `--details` | Shows every flaw, with ids, scores, links and the reason for its position |
| `--json` | Prints the full result for other programs |
| `--fresh` | Checks only what pip would install today, and not what is installed |
| `--source FOLDER` | Says where the project's code is, if it isn't beside the requirements file |
| `--python 3.9` | Checks for the Python version that the project uses |
| `--fail-on RULE` | Chooses what makes the scan fail (see below) |
| `--allow-source` | Accepts packages that may run code during the scan. Only for projects you trust |

## Which versions are checked

Always the versions that pip would install today. If the project folder has a virtual environment with all the listed packages, the installed versions are checked too, because they can be older or newer. The report says which were checked.

## How flaws are ranked

Flaws are compared on one question at a time. A later question only matters when every earlier one is a tie.

1. **Is the package itself malicious?**
2. **Is the flaw known to be used in attacks?** From the US cybersecurity agency's [list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
3. **Is an attack in the next 30 days likely, at 10% or more?** From [EPSS](https://www.first.org/epss/), a public estimate.
4. **Does your project use the package?** Directly, as a command, or through another package. Code used only in tests counts for less.
5. **How likely is an attack, below that 10%?** In two bands, split at 1%.
6. **How severe would it be?** From the CVSS score, in its standard bands.
7. **Is there a fixed version?**

Question 4 is a judgment. The others were [tested against 23 past attacks](docs/ranking-test.md): how high would each flaw have ranked on the day before it was publicly listed as attacked? Using five random samples of other flaws, this order put 14 to 16 of the 23 in the top 10%. Likelihood alone managed 15, and severity alone 10 to 12. So the order is no better than likelihood at picking the top flaws, but its worst miss was about halfway down the list, while likelihood's was near the bottom.

## Rules for your project

Put a `weakestlink.toml` file beside your requirements file:

```toml
# What makes the scan fail. Without this, any finding does.
fail-on = ["known-attacks", "high"]

# A flaw you have decided to live with, for now. A reason and an end date are required.
[[accept]]
id = "CVE-2024-35195"
reason = "We never turn certificate checks off."
until = 2027-03-31

# A package that can't be checked, such as one published only as source code.
[[accept]]
package = "docopt"
reason = "Old, but only our release script uses it."
until = 2027-03-31
```

An end date can be at most a year away. Anyone who can change this file can hide a flaw, so look at it closely when someone proposes a change to your project.

The rules are `any`, `known-attacks`, `likely`, `used`, `high` and `critical`. Malicious packages always fail, and can't be accepted.

The exit code is 0 when nothing fails the scan, 1 when something does, and 2 when some packages couldn't be checked. An incomplete scan is never reported as clean.

## Check every change on GitHub

Save this as `.github/workflows/packages.yml` in your project, and put your own Python version in the last line:

```yaml
name: Check packages

on:
  pull_request:
  schedule:
    - cron: "0 6 * * 1" # every Monday, because new flaws are found all the time

permissions:
  contents: read

jobs:
  weakest-link:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: pipx install git+https://github.com/kareemhsalama/weakest-link
      - run: weakestlink . --fail-on known-attacks --fail-on high --python 3.13
```

## What it can't do

- It knows about published flaws. It can't find new ones, and its warnings about suspicious names are only hints.
- "Your code doesn't seem to use it" isn't proof. Imports made while the program runs, or in notebooks, aren't seen.
- "Tested" means that the new versions fit together and were scanned again. It doesn't mean your code works with them, so run your own tests after upgrading.
- The plan isn't always the smallest one possible. Undoing any single line would make it worse, but a different set of lines could be shorter.
- With `--python`, conditions inside other packages, such as "only on Python 3.9", are still judged by the Python that runs the tool.
- It reads requirements files and the standard `[project]` part of `pyproject.toml`. It doesn't read lock files or Poetry's older format, but it names any that it finds.

Package names, versions and vulnerability ids are sent to PyPI, OSV and EPSS. Your code never leaves your computer.

## Learn more

- [How it works](docs/how-it-works.md): a tour of a scan and of the code
- [Decisions](docs/decisions.md): why it is built this way, and what was rejected
- [Real example](docs/real-example.md): the plan for an older public project, and what it broke
- [Ranking test](docs/ranking-test.md): does the order predict real attacks?

## Development

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e . --group dev
pytest
ruff check . && ruff format --check .
```

Released under the [MIT license](LICENSE).
