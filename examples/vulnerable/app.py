"""Imports one of the two listed packages, so the example shows how that affects the ranking."""

from jinja2 import Template

print(Template("Hello, {{ name }}").render(name="world"))
