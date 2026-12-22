# A real example

[flasky](https://github.com/miguelgrinberg/flasky) is the example app from a well-known book about Flask. Its last change was in July 2017, and it lists 30 packages with exact versions, so it is a fair picture of a project that nobody has updated for years.

This page shows what Weakest Link suggested in December 2026, for Python 3.9, and what the plan would break.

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

## What would break

The app would not start. I haven't run it. This comes from comparing its code, and that of its packages, with the new versions:

| What asks for it | What it needs | What happened to it |
| --- | --- | --- |
| flasky's own `app/models.py` | `TimedJSONWebSignatureSerializer` from itsdangerous | Gone from 2.2.0 |
| Flask-SQLAlchemy 2.2 | `_app_ctx_stack` from Flask | Gone from 3.1.3 |
| Flask-Login 0.4.0 | `_request_ctx_stack` from Flask, `url_decode` and `safe_str_cmp` from Werkzeug | Gone from 3.1.3 and 3.1.9 |
| Flask-WTF 0.14.2 | `Markup` from Jinja2 | Gone from 3.1.6 |

The three Flask extensions would have to be upgraded too, and flasky's sign-in tokens rewritten.

## What this shows

- **The plan is a starting point for old projects.** pip accepts these versions together, because the old extensions say that they work with any newer Flask. They don't, and nothing in the package data reveals it.
- **The warnings matter.** The report marks Flask, Werkzeug, itsdangerous and Jinja2 as big jumps, says that your code wasn't tested, and asks you to read the release notes. Here, that advice is right.
- **Trying real projects finds real bugs.** This one exposed a mistake in Weakest Link itself. SQLAlchemy 1.1.11 has no ready-made download, so pip picked a newer version for another package, and the scan checked that one instead. Two flaws were missed until this was fixed.
