"""Stand in for ``ansible-playbook`` on ``alerts-test-receiver.yml`` (S-030).

No play runs in a test (D-28). Run as a program in place of
``ansible-playbook``, this evaluates the playbook's own tasks with Ansible's
templar against the host variables of the rendered inventory, as the tests of
a role do, and does what each of the three modules the playbook uses would:
hold an ``assert``, make the ``uri`` call, write the ``copy`` on the
controller. So a test of ``cloudfall alerts test-receiver`` exercises the
playbook's templates against whatever listens on the declared bridge port,
and the command reads what the playbook itself handed back.

Each call's argv and rendered inventory are appended to the file
``CLOUDFALL_TEST_CALLS`` names before anything else happens.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any, cast

import yaml
from ansible.errors import AnsibleError
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from cloudfall.ansible_data import unmarked

VERSION = "ansible-playbook [core 2.21.0]"
FAILED = 2
ASSERT = "ansible.builtin.assert"
URI = "ansible.builtin.uri"
COPY = "ansible.builtin.copy"


def stand_in_script() -> str:
    """Return the program to install as ``ansible-playbook``: it runs this file."""
    return (
        f"#!{sys.executable}\n"
        "import runpy\n"
        f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__main__')\n"
    )


def _option(args: list[str], name: str) -> str:
    return args[args.index(name) + 1]


def _evaluate(template: object, variables: dict[str, Any]) -> Any:  # noqa: ANN401
    """Template one value of a task; a value that is no string is itself."""
    if not isinstance(template, str):
        return template
    templar = Templar(loader=DataLoader(), variables=variables)
    return templar.template(trust_as_template(template))


def _holds(conditions: list[str], variables: dict[str, Any]) -> bool:
    templar = Templar(loader=DataLoader(), variables=variables)
    return all(
        bool(templar.evaluate_conditional(trust_as_template(condition)))
        for condition in conditions
    )


def _post(url: str, body: object, timeout: float) -> tuple[int, str] | None:
    """Make the call ``uri`` would; ``None`` when nothing answers.

    Like the module with ``follow_redirects: none`` and ``use_proxy: false``:
    one request to the address itself, and its own status is the answer.
    """
    address = urllib.parse.urlsplit(url)
    connection = http.client.HTTPConnection(
        cast("str", address.hostname), address.port, timeout=timeout
    )
    try:
        connection.request(
            "POST",
            address.path,
            body=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8")
    except OSError:
        return None
    finally:
        connection.close()


def _registered(status: int, content: str) -> dict[str, Any]:
    """Return what ``uri`` registers: ``json`` only for a body that is JSON."""
    registered: dict[str, Any] = {"status": status, "content": content}
    try:
        registered["json"] = json.loads(content)
    except json.JSONDecodeError:
        return registered
    return registered


def _call(task: dict[str, Any], variables: dict[str, Any]) -> str | None:
    """Do the ``uri`` task; return why it failed, or register its result."""
    module = task[URI]
    if module["method"] != "POST" or module["body_format"] != "json":
        return "the stand-in makes a POST with a JSON body only"
    accepted = module["status_code"]
    answer = _post(
        str(_evaluate(module["url"], variables)),
        {name: _evaluate(value, variables) for name, value in module["body"].items()},
        float(_evaluate(module["timeout"], variables)),
    )
    if answer is None:
        return f"Status code was -1 and not {accepted}: Request failed"
    status, content = answer
    if status not in accepted:
        return f"Status code was {status} and not {accepted}"
    variables[task["register"]] = _registered(status, content)
    return None


def _run(task: dict[str, Any], variables: dict[str, Any]) -> str | None:
    """Do one task as its module would; return why it failed, if it did."""
    if ASSERT in task:
        module = task[ASSERT]
        if _holds(module["that"], variables):
            return None
        return str(_evaluate(module["fail_msg"], variables))
    if URI in task:
        return _call(task, variables)
    if COPY in task:
        module = task[COPY]
        try:
            content = _evaluate(module["content"], variables)
        except AnsibleError as error:
            return type(error).__name__
        if not isinstance(content, str):
            return "the content is not text"
        destination = Path(str(_evaluate(module["dest"], variables)))
        destination.touch(mode=int(module["mode"], 8))
        destination.write_text(content, encoding="utf-8")
        return None
    message = f"the stand-in knows no module of the task {task['name']!r}"
    raise SystemExit(message)


def main(args: list[str]) -> int:
    """Stand in for one ``ansible-playbook`` call; return its exit code."""
    if args == ["--version"]:
        sys.stdout.write(f"{VERSION}\n")
        return 0
    inventory = Path(_option(args, "--inventory")).read_text(encoding="utf-8")
    with Path(os.environ["CLOUDFALL_TEST_CALLS"]).open("a", encoding="utf-8") as calls:
        calls.write(json.dumps({"argv": sys.argv, "inventory": inventory}) + "\n")
    [play] = yaml.safe_load(Path(args[-1]).read_text(encoding="utf-8"))
    # Read the values back as Ansible's loader does: an unsafe string is text.
    groups = json.loads(inventory, object_hook=unmarked)["all"]["children"]
    host = _option(args, "--limit")
    if host not in groups[play["hosts"]]["hosts"]:
        sys.stdout.write("skipping: no hosts matched\n")
        return 0
    variables: dict[str, Any] = {
        **groups["cloudfall_servers"]["hosts"][host],
        **{
            name: trust_as_template(value)
            for name, value in play.get("vars", {}).items()
        },
        **json.loads(_option(args, "--extra-vars")),
    }
    for task in play["tasks"]:
        failure = _run(task, variables)
        if failure is not None:
            sys.stderr.write(f"fatal: [{host}]: FAILED! => {failure}\n")
            return FAILED
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
