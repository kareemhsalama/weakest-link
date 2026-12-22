# Decisions

The choices that shaped the tool, what else was possible, and what each choice costs.

## Show edits first, not flaws

People run a scanner to find out what to do. The example has 25 flaws and needs two edits, so the edits come first and the full list is behind `--details`.

**Cost:** building a plan takes several runs of pip, so a scan with findings takes longer than a simple lookup.

## Test the plan instead of calculating it

The fixed versions in vulnerability records could be put together into a list of upgrades without asking pip. But those versions may not fit together, and a new version can have flaws of its own. Resolving and scanning again catches both.

Fewer flaws isn't enough for a plan to be accepted. It also can't have more serious ones than before, or it could trade two minor flaws for a critical one.

**Cost:** time, as above. A project with 48 exact versions took about a minute and a half.

## Move as few lines as possible

The first version let every line change as soon as two didn't fit together. On a project with 48 exact versions, it then changed all 48. Now only the packages that pip names in a conflict may move, first within the same major version. At the end, each edit is undone once, and it is dropped if the result is just as good. The same project now needs 27 edits.

**Cost:** the plan still isn't guaranteed to be the smallest. Finding that would mean trying far more combinations.

## Let pip choose versions

Working out which versions fit together is hard, and the answer has to match what pip will do later. So the tool asks pip.

**Cost:** pip has to be protected from the file being scanned, which is why `requirements.py` rebuilds it.

## Refuse anything that could run code

People scan projects they don't know yet, so a scan mustn't run a project's code. Source packages, local folders and git links can all do that, so they are left out and reported unless you pass `--allow-source`.

A download site named by the project is refused too. This was a mistake in the first version: a ready-made package from such a site could ask for a source package by its web address, and pip then ran that package's build script. [`tests/test_real_pip.py`](../tests/test_real_pip.py) repeats the attack with the real pip.

This lowers the risk but doesn't remove it. pip still downloads and reads files from PyPI that strangers wrote.

**Cost:** some projects can't be checked fully without that option, including those that use a private download site.

## Rank with ordered questions instead of one score

A score such as 87 out of 100 is hard to argue with, because nobody can see what went into it. Ordered questions let the tool say why each flaw is where it is.

**Cost:** a strict order can be blunt. Attack likelihood shows this well: exact percentages almost never tie, so severity would never have a say. That is why likelihood is compared in bands. The limits, 1% and 10%, are a judgment and not a standard.

## Let a likely attack outrank usage

Whether your code uses a package matters, but the check isn't perfect. If an attack is likely, at 10% or more, the flaw ranks high whether or not the package seems to be used.

## Treat listed packages that run as commands as used

Web servers such as `gunicorn` are started by name and never imported. An earlier version of the ranking put them near the bottom. Now, a package that you list yourself and that adds a command counts as used.

**Cost:** development tools such as code formatters count as used too.

## Put a date on every accepted risk

A list of ignored flaws tends to grow and be forgotten. Each entry needs a reason and an end date, and the flaw counts again after that date.

## Never call an incomplete scan clean

If a package couldn't be checked, the report says so and the exit code is 2. A scanner that stays silent about gaps is worse than none.

## Leave out the HTML report

It was planned, but it repeats what the terminal and the JSON output already show. The fix plan was a better use of the time.
