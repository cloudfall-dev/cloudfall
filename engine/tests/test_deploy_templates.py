"""Component service-unit template tests."""

from __future__ import annotations

import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).parents[2]
TEMPLATES = (
    ROOT / "engine" / "ansible" / "roles" / "cloudfall_deploy" / "templates"
)


def _component() -> dict[str, object]:
    return {
        "id": "crm-backend",
        "application": "crm",
        "application_user": "crm",
        "install_root": "/srv/apps/crm/backend",
        "service": {
            "manager": "systemd",
            "name": "crm-backend",
            "command": [
                ".venv/bin/uvicorn",
                "crm.asgi:application",
                "--host",
                "127.0.0.1",
                "--port",
                "8100",
            ],
        },
    }


def _render(
    component: dict[str, object] | None = None,
    environment_path: str = (
        "/srv/apps/crm/backend/shared/env/crm-backend.20261028T000000Z-abcdef2.env"
    ),
) -> str:
    """Render the unit with the whitespace rules Ansible's template module applies."""
    environment = Environment(
        loader=FileSystemLoader(TEMPLATES),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
        trim_blocks=True,
    )
    return environment.get_template("component.service.j2").render(
        cloudfall_deploy_component=_component() if component is None else component,
        cloudfall_deploy_environment_path=environment_path,
    )


# The unit main rendered before a component could declare service.stop (#497).
UNIT_WITHOUT_STOP = "".join(
    f"{line}\n"
    for line in (
        "# Managed by Cloudfall. Local changes will be overwritten.",
        "[Unit]",
        "Description=Cloudfall component crm-backend",
        "After=network.target",
        "",
        "[Service]",
        "Type=exec",
        "User=crm",
        "Group=crm",
        "WorkingDirectory=/srv/apps/crm/backend/current",
        (
            "EnvironmentFile=-/srv/apps/crm/backend/shared/env/"
            "crm-backend.20261028T000000Z-abcdef2.env"
        ),
        (
            "ExecStart=/srv/apps/crm/backend/current/.venv/bin/uvicorn"
            ' "crm.asgi:application" "--host" "127.0.0.1" "--port" "8100"'
        ),
        "Restart=on-failure",
        "RestartSec=2",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
    )
)


def test_a_unit_without_a_stop_timeout_is_byte_identical_to_before() -> None:
    assert _render() == UNIT_WITHOUT_STOP


def test_a_declared_stop_timeout_renders_timeout_stop_sec_and_nothing_else() -> None:
    component = _component()
    service = component["service"]
    assert isinstance(service, dict)
    component["service"] = {**service, "stop": {"timeoutSeconds": 900}}

    assert _render(component) == UNIT_WITHOUT_STOP.replace(
        "RestartSec=2\n", "RestartSec=2\nTimeoutStopSec=900\n"
    )


def test_unit_runs_the_release_command_as_the_application_user() -> None:
    rendered = _render()

    assert "User=crm" in rendered
    assert "WorkingDirectory=/srv/apps/crm/backend/current" in rendered
    assert (
        "ExecStart=/srv/apps/crm/backend/current/.venv/bin/uvicorn"
        ' "crm.asgi:application" "--host" "127.0.0.1" "--port" "8100"'
        in rendered
    )
    # The release's own environment file (D-21), as the deploy computes it.
    assert (
        "EnvironmentFile=-/srv/apps/crm/backend/shared/env/"
        "crm-backend.20261028T000000Z-abcdef2.env"
    ) in rendered
    assert "Restart=on-failure" in rendered
    assert "NoNewPrivileges=true" in rendered
    assert "WantedBy=multi-user.target" in rendered


def _exec_start_words(rendered: str) -> list[str]:
    r"""Split the ``ExecStart=`` line into words by systemd's rules (#811).

    A strict subset: words split at spaces, a word is bare or double-quoted
    whole, ``\\`` is a backslash and ``%%`` a percent sign. Any other
    backslash escape, or any other ``%`` specifier, fails, since systemd would
    rewrite it before the program sees it. A tab or ``'`` outside double
    quotes fails too: systemd splits a word at a tab and reads ``'`` as a
    quote anywhere in a word (#814). ``$`` is left for the second stage.
    """
    (line,) = [
        line for line in rendered.splitlines() if line.startswith("ExecStart=")
    ]
    text = line.removeprefix("ExecStart=")
    words: list[str] = []
    index = 0
    while index < len(text):
        quoted = text[index] == '"'
        index += quoted
        word: list[str] = []
        while index < len(text) and text[index] != ('"' if quoted else " "):
            character = text[index]
            if character in "\\%":
                following = text[index + 1 : index + 2]
                assert following == character, (
                    f"systemd rewrites {character + following!r} in {text!r}"
                )
                index += 1
            else:
                assert character != '"', f"stray quote in {text!r}"
                assert quoted or character not in "\t'", (
                    f"systemd splits or unquotes {character!r} in {text!r}"
                )
            word.append(character)
            index += 1
        if quoted:
            assert text[index : index + 1] == '"', f"unclosed quote in {text!r}"
            index += 1
        assert text[index : index + 1] in ("", " "), f"run-on word in {text!r}"
        index += 1
        words.append("".join(word))
    return words


def _expand_environment(word: str, environment: dict[str, str]) -> str:
    """Expand ``$$``, ``$NAME`` and ``${NAME}`` as systemd does at exec time.

    systemd expands ``${NAME}`` anywhere in a word but a braceless ``$NAME``
    only as a whole word (systemd.service(5), "Command lines"); inside a larger
    word it stays literal.
    """
    if re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", word):
        return environment[word[1:]]
    result: list[str] = []
    index = 0
    while index < len(word):
        if word[index] != "$":
            result.append(word[index])
            index += 1
        elif word[index + 1 : index + 2] == "$":
            result.append("$")
            index += 2
        elif word[index + 1 : index + 2] == "{":
            end = word.index("}", index)
            result.append(environment[word[index + 2 : end]])
            index = end + 1
        else:
            result.append("$")
            index += 1
    return "".join(result)


def test_exec_start_hands_the_program_the_declared_arguments() -> None:
    r"""``%`` and ``\`` reach the program as written; ``$PORT`` still expands.

    A braceless ``$PORT`` expands only as a whole word; inside a larger word
    only ``${PORT}`` does.
    """
    component = _component()
    component["install_root"] = "/srv/apps/100%/backend"
    component["service"] = {
        "manager": "systemd",
        "name": "crm-backend",
        "command": [
            "bin/web%q",
            "--log-format=%h",
            "100%%",
            "$PORT",
            "127.0.0.1:$PORT",
            "127.0.0.1:${PORT}",
            "--port=${PORT}",
            "price=$$5",
            "C:\\temp\\n",
            "trailing\\",
            "last",
        ],
    }

    words = _exec_start_words(_render(component))

    assert words == [
        "/srv/apps/100%/backend/current/bin/web%q",
        "--log-format=%h",
        "100%%",
        "$PORT",
        "127.0.0.1:$PORT",
        "127.0.0.1:${PORT}",
        "--port=${PORT}",
        "price=$$5",
        "C:\\temp\\n",
        "trailing\\",
        "last",
    ]
    assert [_expand_environment(word, {"PORT": "8100"}) for word in words] == [
        "/srv/apps/100%/backend/current/bin/web%q",
        "--log-format=%h",
        "100%%",
        "8100",
        "127.0.0.1:$PORT",
        "127.0.0.1:8100",
        "--port=8100",
        "price=$5",
        "C:\\temp\\n",
        "trailing\\",
        "last",
    ]


def test_an_absolute_executable_with_a_percent_sign_is_escaped() -> None:
    component = _component()
    component["service"] = {
        "manager": "systemd",
        "name": "crm-backend",
        "command": ["/opt/50%off/bin/serve", "--root=\\srv"],
    }

    assert _exec_start_words(_render(component)) == [
        "/opt/50%off/bin/serve",
        "--root=\\srv",
    ]


def test_a_relative_executable_with_a_space_stays_one_word() -> None:
    component = _component()
    component["install_root"] = "/srv/apps/100%/backend"
    component["service"] = {
        "manager": "systemd",
        "name": "crm-backend",
        "command": ["bin/my server", "--port", "8100"],
    }

    assert _exec_start_words(_render(component)) == [
        "/srv/apps/100%/backend/current/bin/my server",
        "--port",
        "8100",
    ]


def test_an_absolute_executable_with_whitespace_and_a_quote_stays_one_word() -> None:
    component = _component()
    component["service"] = {
        "manager": "systemd",
        "name": "crm-backend",
        "command": ["/opt/my app/it's\\\tserve", "last"],
    }

    assert _exec_start_words(_render(component)) == [
        "/opt/my app/it's\\\tserve",
        "last",
    ]


def test_the_plain_fixture_splits_into_its_declared_words() -> None:
    assert _exec_start_words(_render()) == [
        "/srv/apps/crm/backend/current/.venv/bin/uvicorn",
        "crm.asgi:application",
        "--host",
        "127.0.0.1",
        "--port",
        "8100",
    ]


def _path_setting(rendered: str, name: str) -> str:
    r"""Read a path setting as systemd does: ``%%`` is a percent sign (#816).

    Any other ``%`` specifier fails, since systemd would replace it.
    ``WorkingDirectory=`` and ``EnvironmentFile=`` take the value whole and
    expand specifiers only, so ``\`` and spaces are left as written.
    """
    (line,) = [line for line in rendered.splitlines() if line.startswith(f"{name}=")]
    value = line.removeprefix(f"{name}=")
    result: list[str] = []
    index = 0
    while index < len(value):
        if value[index] == "%":
            following = value[index + 1 : index + 2]
            assert following == "%", f"systemd expands %{following} in {value!r}"
            index += 1
        result.append(value[index])
        index += 1
    return "".join(result)


def test_unit_paths_under_an_install_root_with_a_percent_sign_are_as_declared() -> None:
    install_root = "/srv/apps/a%q/back end\\x41"
    environment_path = (
        f"{install_root}/shared/env/crm-backend.20261028T000000Z-abcdef2.env"
    )
    component = _component()
    component["install_root"] = install_root

    rendered = _render(component, environment_path)

    assert _path_setting(rendered, "WorkingDirectory") == f"{install_root}/current"
    assert _path_setting(rendered, "EnvironmentFile") == f"-{environment_path}"
