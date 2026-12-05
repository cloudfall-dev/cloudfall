"""S-030: what ``config validate`` accepts in a receiver, the bridge starts on.

The receivers bridge reads every application's receivers when it starts and
refuses the whole ``receivers.json`` (exit 2) for one webhook ``url`` or one
``repository`` it does not accept, so a value the SDK let through would stop
the bridge for every application at the first deploy. Each row here is
declared in a project and validated by the SDK, and written into the
configuration the SDK renders and handed to the real
``cloudfall-receivers.py``; the two must give the same verdict, the one the
row names, on the rows both accept as on the rows both refuse.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from cloudfall.application_receivers import receivers_config
from cloudfall.validation import ConfigValidationError, validate_config
from receivers_bridge import Bridge, credentials
from receivers_project import RECEIVERS, SCHEMAS, inventory_of, receivers_project

if TYPE_CHECKING:
    from pathlib import Path


@dataclasses.dataclass(frozen=True)
class Declared:
    """One field of the example's receivers: where it is and what it holds."""

    kind: str
    name: str
    value: str


WEBHOOK_URL = Declared(
    kind="webhook", name="url", value="https://automation.example.com/hooks/cloudfall"
)
REPOSITORY = Declared(kind="githubIssue", name="repository", value="acme/crm")
# The exit of a program that refuses its configuration
REFUSED = 2
OK = 200
URLS_BOTH_ACCEPT = [
    WEBHOOK_URL.value,
    "https://automation.example.com",
    "https://automation.example.com/",
    "https://automation.example.com:8443/hooks",
    "https://automation.example.com:65535/hooks",
    # A port of nothing and a port of 0 are read as ports
    "https://automation.example.com:/hooks",
    "https://automation.example.com:0/hooks",
    "https://203.0.113.7/hooks",
    "https://[2001:db8::7]/hooks",
    "https://[2001:db8::7]:8443/hooks",
    "https://xn--automatizacin-kkb.example.com/hooks",
    # A mark with nothing after it is no query and no fragment
    "https://automation.example.com/hooks?",
    "https://automation.example.com/hooks#",
    "https://automation.example.com/hooks%3Ftoken%3Dvalue",
    "https://automation.example.com/" + "a" * 469,
]
URLS_BOTH_REFUSE = [
    # No host
    "https://",
    "https:///hooks",
    "https://:8443/hooks",
    # A user or a password
    "https://operator@automation.example.com/hooks",
    "https://operator:word@automation.example.com/hooks",
    "https://@automation.example.com/hooks",
    "https://:word@automation.example.com/hooks",
    # A query or a fragment
    "https://automation.example.com/hooks?token=value",
    "https://automation.example.com/hooks#fragment",
    "https://automation.example.com?token=value",
    # A port that is no number up to 65535
    "https://automation.example.com:65536/hooks",
    "https://automation.example.com:-1/hooks",
    "https://automation.example.com:https/hooks",
    # Not ASCII, in the host or after it
    "https://automatización.example.com/hooks",
    "https://automation.example.com/höoks",
    # A host that cannot be read
    "https://[::1/hooks",
    "https://[not-an-address]/hooks",
    # A space, a control character, too long
    "https://automation.example.com/ho oks",
    "https://automation.example.com/hooks\n",
    "https://automation.example.com/hooks\x7f",
    "https://automation.example.com/" + "a" * 470,
    # Not https
    "http://automation.example.com/hooks",
    "ftp://automation.example.com/hooks",
    "automation.example.com/hooks",
    "",
]
REPOSITORIES_BOTH_ACCEPT = [
    REPOSITORY.value,
    "a/b",
    "acme/.github",
    "acme/crm.py",
    "acme/a..b",
    "acme/...",
    "acme-corp/crm_api-2",
    "a" * 39 + "/" + "b" * 100,
]
REPOSITORIES_BOTH_REFUSE = [
    # An owner that is dots
    "./crm",
    "../crm",
    # Not an owner and a name
    "acme",
    "acme/",
    "/crm",
    "acme/crm/issues",
    "-acme/crm",
    "acme/crm api",
    "acme/crm\n",
    "a" * 40 + "/crm",
    "acme/" + "b" * 101,
    "",
]
# cloudfall-dev/cloudfall#690 makes the program refuse a repository whose name
# is ``.`` or ``..``, which the SDK refuses already. Until that fix is in this
# branch's base the two differ on these rows alone. Once it is, the rows pass,
# the strict mark fails them, and the mark is to be deleted: the rows then
# belong to REPOSITORIES_BOTH_REFUSE.
UNTIL_690 = pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="the bridge accepts this repository until #690 is merged",
)
REPOSITORIES_THE_BRIDGE_REFUSES_WITH_690 = ["acme/.", "acme/.."]
# What the SDK alone refuses. The schema holds a URL to ``https`` and an owner
# to GitHub's own rule; the program takes ``http`` for a loopback address (how
# a test points it at a stand-in), a scheme in capitals and an owner that ends
# in a hyphen. The difference is on the safe side: the program starts on all
# the SDK accepts.
ONLY_THE_SDK_REFUSES = [
    (WEBHOOK_URL, "http://127.0.0.1:8080/hooks"),
    (WEBHOOK_URL, "http://[::1]:8080/hooks"),
    (WEBHOOK_URL, "HTTPS://automation.example.com/hooks"),
    (REPOSITORY, "acme-/crm"),
]


def _declare(tmp_path: Path, field: Declared, value: str) -> Path:
    """Declare the example's receivers with one field's value replaced."""
    old = f"{field.name}: {field.value}"
    assert RECEIVERS.count(old) == 1
    # A JSON string is a YAML one: no character of the value is read as YAML
    receivers = RECEIVERS.replace(old, f"{field.name}: {json.dumps(value)}")
    return receivers_project(tmp_path / "config", receivers=receivers)


def _validates(project: Path) -> bool:
    """Whether the SDK's validation accepts the project."""
    try:
        validate_config(project, SCHEMAS)
    except ConfigValidationError:
        return False
    return True


def _render(project: Path) -> dict[str, Any]:
    """``receivers.json`` as the SDK renders it for a project that validates."""
    inventory = inventory_of(project)
    (stack,) = inventory.logging_stacks
    return cast("dict[str, Any]", receivers_config(inventory, stack))


@pytest.fixture(scope="module")
def rendered(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """``receivers.json`` of the example's receivers as they are written."""
    return _render(receivers_project(tmp_path_factory.mktemp("example") / "config"))


def _with(rendered: dict[str, Any], field: Declared, value: str) -> dict[str, Any]:
    """Return the rendered configuration with one receiver's field replaced."""
    configuration = copy.deepcopy(rendered)
    (receiver,) = (
        each
        for each in configuration["applications"]["crm"]["receivers"]
        if field.kind in each
    )
    assert receiver[field.kind][field.name] == field.value
    receiver[field.kind][field.name] = value
    return configuration


def _starts(directory: Path, configuration: dict[str, Any]) -> bool:
    """Whether the real program starts on a configuration, or refuses it."""
    directory.mkdir()
    bridge = Bridge(directory, configuration, credentials(configuration))
    try:
        bridge.start()
    except AssertionError:
        # It stopped before it listened: only the exit of a refused
        # configuration counts, not a crash or a port it could not take
        assert bridge.wait_for_exit() == REFUSED, bridge.journal()
        return False
    try:
        assert bridge.get("/v1/status").status == OK
    finally:
        bridge.stop()
    return True


def _verdicts(
    tmp_path: Path, rendered: dict[str, Any], field: Declared, value: str
) -> tuple[bool, bool]:
    """Return whether the SDK validates a value and whether the program starts."""
    project = _declare(tmp_path, field, value)
    configuration = _with(rendered, field, value)

    validates = _validates(project)
    starts = _starts(tmp_path / "bridge", configuration)

    if validates:
        # The value reaches the program as it was written: what was started
        # is the configuration a deploy would install
        assert _render(project) == configuration
    return validates, starts


@pytest.mark.parametrize(
    ("url", "accepted"),
    [
        *((url, True) for url in URLS_BOTH_ACCEPT),
        *((url, False) for url in URLS_BOTH_REFUSE),
    ],
)
def test_config_validate_and_the_bridge_agree_on_a_webhook_url(
    tmp_path: Path,
    rendered: dict[str, Any],
    url: str,
    accepted: bool,  # noqa: FBT001 - the row's verdict
) -> None:
    validates, starts = _verdicts(tmp_path, rendered, WEBHOOK_URL, url)

    assert (validates, starts) == (accepted, accepted)


@pytest.mark.parametrize(
    ("repository", "accepted"),
    [
        *((repository, True) for repository in REPOSITORIES_BOTH_ACCEPT),
        *((repository, False) for repository in REPOSITORIES_BOTH_REFUSE),
        *(
            pytest.param(repository, False, marks=UNTIL_690)
            for repository in REPOSITORIES_THE_BRIDGE_REFUSES_WITH_690
        ),
    ],
)
def test_config_validate_and_the_bridge_agree_on_a_repository(
    tmp_path: Path,
    rendered: dict[str, Any],
    repository: str,
    accepted: bool,  # noqa: FBT001 - the row's verdict
) -> None:
    validates, starts = _verdicts(tmp_path, rendered, REPOSITORY, repository)

    assert (validates, starts) == (accepted, accepted)


@pytest.mark.parametrize(("field", "value"), ONLY_THE_SDK_REFUSES)
def test_what_the_sdk_alone_refuses_the_bridge_would_start_on(
    tmp_path: Path, rendered: dict[str, Any], field: Declared, value: str
) -> None:
    validates, starts = _verdicts(tmp_path, rendered, field, value)

    assert (validates, starts) == (False, True)
