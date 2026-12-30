"""``cloudfall.app`` split into one module per command group, no command changed (#230).

Every command still registers on ``cloudfall.app.app`` with the interface it had
in the one module: its flags, help, exit codes and output schema, as the
manifest describes them, digest for digest.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pkgutil
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING

import cloudfall
from cloudfall import app as app_module
from cloudfall.app import app
from cloudfall.project import RecordStore
from cloudfall.resources import default_engine_directory, default_schema_directory

if TYPE_CHECKING:
    from types import ModuleType

# Each command's manifest entry as `main` gave it before the split: the first 16
# hex digits of the SHA-256 of its canonical JSON, the checkout's absolute
# schema and engine directories written as <schemas> and <engine>. A change to
# a command's interface changes its digest here in the same pull request.
BEFORE_THE_SPLIT = {
    "add.baseline": "24b5b4f5e4592b1e",
    # --type, the deprecated name of --baseline, went in 0.9.0 (#918), and
    # with it `add server-type`.
    "add.server": "3d41db68573def5b",
    "add.ssh-key": "0cd38aa4ec5c29a6",
    "agent.investigate": "8a1f9589505ff121",
    "alerts.test": "0a7f7eae9013b71d",
    "alerts.test-receiver": "480ec3de400f70c5",
    "audit": "1eadd5331b8c4d94",
    "backup.run": "7fbcf6873fad4b1a",
    "backup.verify": "aecb2de15c0c5fda",
    "baseline.converge": "3dcd24f350d6c67c",
    "config.upgrade": "8669f69d882eb9cb",
    "config.validate": "4b56bf4016281347",
    "dashboard.build": "9328f41ed3d703d3",
    "dashboard.serve": "a3047e0cf6f586c1",
    "data.copy": "6a6d949f9b6ba87a",
    "decisions.approve": "a7cca8f98c677a0b",
    "decisions.list": "8ddec9b6a66026db",
    "decisions.mark-interrupted": "67e332f3ae5d08f2",
    "decisions.show": "42818274c7111e19",
    "deploy": "6b947b542f0a717a",
    "domains.apply": "cde30da3b7a89968",
    "domains.observe": "5cd0134ff66e26b1",
    "health": "ba98df09d7030637",
    "import.render": "a707ad9d37a3ddfd",
    "import.render-api": "bd9cf5d7b6553041",
    "init": "a3b58ae2c0b247f1",
    "inventory.show": "156a866fec8e8884",
    "lock.clear": "d961ef086104c368",
    "logging.deploy": "7f8cc0f4ba20d043",
    "logging.open": "078f999335df2a51",
    "logging.operator-certificate": "fde1101cee302203",
    "migrate": "2ab15bbc927829e8",
    "observe": "eb50e521de4e4b49",
    "operations.list": "f1a9b06e52323429",
    "operations.propose": "cd397978395c0f1a",
    "operations.show": "717205ab157796ce",
    "operator.approve": "5e85a8fb385a5a36",
    "operator.list": "fc58fac6ce7b1255",
    "operator.mark-interrupted": "7792c6e2d2b86c6d",
    "operator.run": "cf7a3b9bad16f35f",
    "operator.show": "53ebcf5fabb155fb",
    "release.approve": "1209f72d97110739",
    "requirements.show": "847e2577b9d9bde5",
    "restart": "6fdf410f72043a14",
    "rollback": "9c870e0fd7eb0187",
    "secrets.generate": "c054f39183b0e774",
    "secrets.input": "21d08314df238802",
    "secrets.render": "7364484ae66848b3",
    "services.observe": "0f7355c72dcd2c7a",
    "services.status": "9ac9c39675d040aa",
    "why": "e45644e11c9bdc1c",
}


def _digest(entry: object) -> str:
    text = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    text = text.replace(str(default_schema_directory()), "<schemas>")
    text = text.replace(str(default_engine_directory()), "<engine>")
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _group_modules() -> list[ModuleType]:
    return [
        import_module(f"cloudfall.{found.name}")
        for found in pkgutil.iter_modules(cloudfall.__path__)
        if found.name.startswith("app_")
    ]


def test_every_command_keeps_its_interface() -> None:
    commands = app.manifest()["commands"]
    assert isinstance(commands, dict)
    builtins = {path.value for path in app.builtins}

    digests = {
        path: _digest(entry)
        for path, entry in commands.items()
        if path not in builtins
    }

    assert digests == BEFORE_THE_SPLIT


def test_each_command_is_in_a_group_module() -> None:
    modules = {module.__name__ for module in _group_modules()}

    handlers = {
        path.value: command.handler.__module__
        for path, command in app.commands.items()
        if path not in app.builtins
    }

    assert set(handlers) == set(BEFORE_THE_SPLIT)
    assert set(handlers.values()) <= modules
    assert len(modules) >= 8


def test_every_name_a_group_module_defines_is_importable_from_cloudfall_app() -> None:
    for module in _group_modules():
        defined = {
            name
            for name, value in vars(module).items()
            if getattr(value, "__module__", None) == module.__name__
        }
        missing = {
            name
            for name in defined
            if getattr(app_module, name, None) is not getattr(module, name)
        }
        assert defined
        assert missing == set()


def test_no_option_of_a_group_module_defaults_to_a_store_outside_the_record() -> None:
    legacy = {Path(store.legacy_directory) for store in RecordStore}

    defaults = [
        (f"{value.__module__}.{value.__name__}.{field.name}", field.default)
        for module in _group_modules()
        for value in vars(module).values()
        if isinstance(value, type) and dataclasses.is_dataclass(value)
        for field in dataclasses.fields(value)
        if isinstance(field.default, Path)
    ]

    assert defaults
    assert [(name, path) for name, path in defaults if path in legacy] == []
