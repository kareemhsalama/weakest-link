# A real example

[flasky](https://github.com/miguelgrinberg/flasky) is the example app from a well-known book about Flask. Its last change was in July 2017, and it lists 30 packages with exact versions, so it is a fair picture of a project that nobody has updated for years.

This page shows what Weakest Link suggested in December 2026, for Python 3.9, and what happened when the plan was applied.

```sh
weakestlink requirements/common.txt --python 3.9
```

## The plan

39 known vulnerabilities in 10 packages. Changing 13 lines clears 35 of them:

| Package | From | To |
| --- | --- | --- |
| Flask | 0.12.2 | 3.1.3 |
| Flask-HTTPAuth | 3.2.3 | 4.8.1 |
| Werkzeug | 0.12.2 | 3.1.9 |
| SQLAlchemy | 1.1.11 | 1.3.20 |
| blinker | 1.4 | 1.9.0 |
| click | 6.7 | 8.1.8 |
| itsdangerous | 0.24 | 2.2.0 |
| MarkupSafe | 1.1.1 | 3.0.4 |
| bleach | 2.0.0 | 3.3.0 |
| Markdown | 2.6.8 | 3.8.1 |
| Jinja2 | 2.9.6 | 3.1.6 |
| html5lib | 0.999999999 | 1.1 |
| Mako | 1.0.7 | 1.3.12 |

The other four flaws are in bleach, Mako and python-dotenv. The report says why: their fixed versions need Python 3.10 or later.

14 of the 30 listed packages were published only as source code, so they weren't fully checked. Their exact versions were still looked up.

## What broke

Everything, at first. flasky has 34 tests that don't need a web browser, and all of them passed with the old versions. After the plan, pip installed every package without complaint, but the app no longer started, so no test could run.

These were the causes, in the order they appeared:

| Step | What was wrong | What fixed it |
| --- | --- | --- |
| 1 | Old Flask extensions use parts of Flask, Werkzeug and Jinja2 that no longer exist | Upgrading eight packages together: Flask-SQLAlchemy, Flask-Login, Flask-WTF, Flask-Migrate, Flask-Mail, Flask-Moment, Flask-PageDown and WTForms. SQLAlchemy went up to 2.0 as well |
| 2 | flasky makes its sign-in tokens with a class that itsdangerous has removed | A replacement of about 15 lines |
| 3 | One function in Flask-SQLAlchemy has a new name | One line |
| 4 | Checking email addresses now needs a separate package | Installing `email_validator` |
| 5 | Two tests expected full web addresses, and new pages now get short ones | Changing the two tests |

32 of the 34 tests passed after step 4, and all 34 after step 5. The one test that clicks through the site in a real browser wasn't run. Passing tests also don't prove that everything works.

## What this shows

- **For a project this old, the plan is a starting point.** pip accepts these versions together because the old extensions claim to work with any newer Flask. They don't, and nothing in the package data says so.
- **The warnings are there for a reason.** The report marks Flask, Werkzeug, itsdangerous and Jinja2 as big jumps, says that your code wasn't tested, and asks you to read the release notes.
- **Trying real projects finds real bugs.** This one exposed a mistake in Weakest Link itself. SQLAlchemy 1.1.11 has no ready-made download, so pip picked a newer version for another package, and the scan checked that one instead. Two flaws were missed until this was fixed.
