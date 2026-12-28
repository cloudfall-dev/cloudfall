"""A plain Jinja environment for a role's templates, with Ansible's filters.

Ansible's ``template`` module renders a role's templates on a host, with
Ansible's filters registered. A test that renders one with plain Jinja
registers the same filters, Ansible's own functions, so it renders what the
host gets.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ansible.plugins.filter.core import quote
from jinja2 import Environment, FileSystemLoader, StrictUndefined

if TYPE_CHECKING:
    from pathlib import Path


def role_environment(templates: Path, *, trim_blocks: bool = True) -> Environment:
    """Jinja with the whitespace rules and filters Ansible's template module has."""
    environment = Environment(
        loader=FileSystemLoader(templates),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - role templates are not HTML.
        keep_trailing_newline=True,
        trim_blocks=trim_blocks,
    )
    environment.filters["quote"] = quote
    return environment
