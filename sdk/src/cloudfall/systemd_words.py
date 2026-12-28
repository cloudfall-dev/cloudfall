"""Environment variables in a systemd ``ExecStart=`` word.

systemd expands a braceless ``$NAME`` only as a whole word and ``${NAME}``
anywhere in a word; ``$$`` is a literal ``$`` (systemd.service(5), "Command
lines"). The Render importer and a declared ``service.command`` both write a
variable through :func:`systemd_variable`, so the two can't drift apart (#869).
"""

from __future__ import annotations

import re

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BRACED = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def systemd_variable(name: str, *, whole_word: bool) -> str:
    """Write a reference to variable ``name`` that systemd expands.

    A whole word stays braceless, which systemd splits at whitespace; inside a
    larger word it is braced, the only form systemd expands there.
    """
    if _NAME.fullmatch(name) is None:
        message = f"invalid environment variable name: {name!r}"
        raise ValueError(message)
    return f"${name}" if whole_word else f"${{{name}}}"


def brace_in_word_variables(word: str) -> str:
    """Brace each braceless ``$NAME`` inside a larger unquoted systemd word.

    A whole-word ``$NAME``, a braced ``${NAME}``, ``$$`` and any other ``$``
    are kept as written.
    """
    parts: list[str] = []
    index = 0
    while index < len(word):
        if word[index] != "$":
            parts.append(word[index])
            index += 1
            continue
        if word.startswith("$$", index):
            parts.append("$$")
            index += 2
            continue
        braced = _BRACED.match(word, index)
        if braced is not None:
            parts.append(braced.group(0))
            index = braced.end()
            continue
        bare = _NAME.match(word, index + 1)
        if bare is None:
            parts.append("$")
            index += 1
            continue
        whole_word = index == 0 and bare.end() == len(word)
        parts.append(systemd_variable(bare.group(0), whole_word=whole_word))
        index = bare.end()
    return "".join(parts)
