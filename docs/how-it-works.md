# How it works

This page follows one scan from start to finish, and says which file does what. To read the code, start with [`scan.py`](../src/weakestlink/scan.py). Its `scan()` function runs every step below in order.

## Words to know first

| Word | Meaning |
| --- | --- |
| Dependency | A package that your project needs. It is direct if you list it, and indirect if another package brings it in |
| Virtual environment | A private set of packages, usually in a folder called `.venv`. Each project has its own, so that projects can use different versions |
| Resolve | Choose one version of every package so that they all fit together |
| Wheel | A ready-made package. Reading one doesn't run its code, unlike a source package |
| CVE, GHSA, PYSEC, MAL | Ids for flaws in different databases. MAL marks a malicious package |
| CVSS | A severity score from 0 to 10 |
| EPSS | The estimated chance that a flaw is attacked in the next 30 days |
| KEV | The US cybersecurity agency's list of flaws known to be used in attacks |
| CWE | A code for the kind of mistake behind a flaw |

## The whole scan

```mermaid
flowchart TD
    A["requirements.txt or pyproject.toml"] --> B["1. Work out exact versions"]
    V["The project's virtual environment, if it has one"] --> B
    B --> C["2. Look up known flaws"]
    C --> D["3. Rank them"]
    K["Known attacks and attack likelihood"] --> D
    I["Imports in your code"] --> D
    D --> E["4. Check for suspicious names"]
    E --> F["5. Test a fix plan"]
    F --> G["Report or JSON"]
    F -. "try new versions" .-> B
```

The dotted arrow is the main idea. The plan isn't a guess: each version of it goes through steps 1 and 2 again before you see it.

## Step by step

### 1. Work out exact versions

**Reading the file** ([`requirements.py`](../src/weakestlink/requirements.py)). Requirements files can contain options, and pip obeys them. One of them, `--no-binary`, makes pip run a package's own script. So pip never gets your file. The tool copies the safe parts into a new one and reports what it left out.

**Choosing versions** ([`resolve.py`](../src/weakestlink/resolve.py)). The example lists only two packages, but they need five more. pip's dry run works out all seven without installing any. If pip can't find a package, that package is set aside with an explanation and the rest are still checked.

**Reading what is installed** ([`installed.py`](../src/weakestlink/installed.py)). If the project has a virtual environment, its packages are read from the text files that pip leaves there. Those are the versions really in use, so they are looked up as well.

### 2. Look up known flaws

[`osv.py`](../src/weakestlink/osv.py) asks [OSV](https://osv.dev), a public database, about every package at once. OSV combines several sources, so one flaw often has two or three records. Records that share an id are merged into one finding.

### 3. Rank them

- [`signals.py`](../src/weakestlink/signals.py) fetches the list of known attacks and the likelihood of new ones.
- [`imports.py`](../src/weakestlink/imports.py) reads the `import` lines in your code without running it. It also reads each package's file list, because names differ: `scikit-learn` is imported as `sklearn`.
- [`rank.py`](../src/weakestlink/rank.py) works out how each package is used and puts the flaws in order. The questions it asks are listed at the top of the file.

If you import `requests`, then `urllib3` counts as used too, because `requests` relies on it.

### 4. Check for suspicious names

[`suspicious.py`](../src/weakestlink/suspicious.py) warns about packages less than 30 days old, and names one typing mistake away from a popular package. It compares them with a saved list of popular names.

### 5. Test a fix plan

[`plan.py`](../src/weakestlink/plan.py) searches for lines to change:

1. For each package with flaws, find the smallest upgrade with the fewest known flaws.
2. Change only those lines, and ask pip whether everything still fits together.
3. If it doesn't, pip names the packages that are in the way. Let those move too, first within the same major version, and ask again.
4. Look up every resulting package again. New versions can bring new flaws, so repeat this up to four times.
5. Undo each edit once, and drop the ones that turn out not to be needed.
6. With up to eight edits, make them one at a time and count how many flaws each one clears.

A plan is only kept if the new scan finds fewer flaws than before, and no more serious ones.

## The other files

| File | What it does |
| --- | --- |
| [`models.py`](../src/weakestlink/models.py) | The data that passes between the steps |
| [`cli.py`](../src/weakestlink/cli.py) | Reads what you typed, shows progress and sets the exit code |
| [`report.py`](../src/weakestlink/report.py) | Prints the report and the `explain` page |
| [`words.py`](../src/weakestlink/words.py) | Turns security terms into plain sentences |
| [`json_report.py`](../src/weakestlink/json_report.py) | Prints the result for other programs |
| [`projects.py`](../src/weakestlink/projects.py) | Finds many projects and merges their plans |
| [`locate.py`](../src/weakestlink/locate.py) | Finds the file to scan, and names the lists of packages that aren't read |
| [`policy.py`](../src/weakestlink/policy.py) | Reads accepted risks and rules for failing |
| [`pypi.py`](../src/weakestlink/pypi.py) | Asks PyPI which versions of a package exist and work here |
| [`http.py`](../src/weakestlink/http.py) | Web settings shared by every lookup |

## The tests

The tests don't use the internet. [`tests/conftest.py`](../tests/conftest.py) contains a small pretend one, with a few packages, their flaws and a simple stand-in for pip. [`tests/test_cli.py`](../tests/test_cli.py) runs whole scans against it, so it is a good place to see how the tool should behave. [`tests/test_large_project.py`](../tests/test_large_project.py) plans for 48 packages at once, and [`tests/test_real_pip.py`](../tests/test_real_pip.py) uses the real pip to check that a scan runs no code.
