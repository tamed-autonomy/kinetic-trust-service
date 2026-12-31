"""Checks of what an operator wrote, with messages that name the place."""

import re

__all__ = [
    "WORDS",
    "DeclarationRefused",
    "check_amount",
    "check_number",
    "check_object",
    "check_text",
]

# Any text that says something, in one line.
WORDS = re.compile(r"\S(.{0,998}\S)?")
# Half of a character. No file can hold it, so nobody can sign it.
_HALVES = re.compile("[\ud800-\udfff]")


class DeclarationRefused(Exception):
    """The declaration is not the operator's, not complete, or not the newest."""


def check_object(value, where, *members, optional=()):
    if type(value) is not dict:
        raise DeclarationRefused(f"{where}: needs an object")
    for name in sorted(set(members) - set(value)):
        raise DeclarationRefused(f"{where}: {name} is missing")
    for name in sorted(set(value) - set(members) - set(optional)):
        raise DeclarationRefused(f"{where}: {name} is unknown")


def check_text(value, form, where):
    if (
        type(value) is not str
        or not form.fullmatch(value)
        or _HALVES.search(value) is not None
    ):
        raise DeclarationRefused(f"{where}: {value!r} does not fit")


def check_number(value, highest, where, *, lowest=1):
    if type(value) is not int or not lowest <= value <= highest:
        raise DeclarationRefused(
            f"{where}: needs a whole number from {lowest} to {highest}"
        )


def check_amount(value, highest, where, *, lowest=0):
    """Take a number that need not be whole."""
    if type(value) not in (int, float) or not lowest <= value <= highest:
        raise DeclarationRefused(f"{where}: needs a number from {lowest} to {highest}")
