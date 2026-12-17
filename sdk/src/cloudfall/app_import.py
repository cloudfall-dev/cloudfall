"""``import render`` and ``import render-api``.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING

from treaty import Arg, Ctx, Exit, Flag

from cloudfall.app import (
    _NOT_WRITABLE,
    Payload,
    ProjectArgs,
    ProjectDirectory,
    _config_invalid,
    _inside_project,
    _not_writable,
    app,
)

# treaty reads the options' types at registration
from cloudfall.domain import ResourceId  # noqa: TC001
from cloudfall.importer import ImportTargets, RenderImportError, import_render_blueprint
from cloudfall.render_api import (
    ERROR_API_UNREACHABLE,
    RENDER_API_URL,
    HttpRenderApiClient,
    import_render_api,
    read_api_key,
)
from cloudfall.validation import ConfigValidationError

if TYPE_CHECKING:
    from collections.abc import Callable


# import render, render-api


imports = app.group("import", description="Import external platform definitions")


@dataclass(frozen=True, slots=True, kw_only=True)
class ImportArgs(ProjectArgs):
    """Options both importers share."""

    application: ResourceId = Flag(
        description="Cloudfall application id (also the application's Linux user)"
    )
    server: ResourceId = Flag(
        description="Declared server id that receives every imported resource"
    )
    output_dir: Path = Flag(
        default=Path("tmp/import/config"),
        description="Config fragment output directory (default: tmp/import/config)",
    )
    env_dir: Path = Flag(
        default=Path("tmp/import/env"),
        description="Environment file output directory (default: tmp/import/env)",
    )

    def __post_init__(self) -> None:
        """Keep relative output paths inside the project."""
        _inside_project(self.output_dir, "output-dir")
        _inside_project(self.env_dir, "env-dir")

    def targets(self, project: ProjectDirectory) -> ImportTargets:
        """Return where the imported resources land."""
        return ImportTargets(
            application_id=self.application,
            server_id=self.server,
            project_directory=project.path / self.output_dir,
            environment_directory=project.path / self.env_dir,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ImportBlueprintArgs(ImportArgs):
    """Arguments of ``import render``."""

    blueprint: Path = Arg(description="render.yaml blueprint, relative to the project")


@dataclass(frozen=True, slots=True, kw_only=True)
class ImportApiArgs(ImportArgs):
    """Arguments of ``import render-api``."""

    api_key_file: Path = Flag(
        description="File containing only the Render API key",
        # The flag names a file; the key itself never reaches argv.
        secret=False,
    )
    api_url: str = Flag(
        default=RENDER_API_URL,
        description="Render API base URL (default: https://api.render.com/v1)",
    )


class ImportedPayload(Payload):
    """``import render``: the resources written and what could not be mapped."""

    command = "import render"
    writes = True


class ImportedApiPayload(Payload):
    """``import render-api``: the resources written from the live workspace."""

    command = "import render-api"
    writes = True


_IMPORT_EXIT_CODES = [
    "PROJECT_INVALID",
    "PROJECT_FORMAT_UNSUPPORTED",
    "CONFIG_INVALID",
    "PRECONDITION",
    "PERMISSION_DENIED",
]


@imports.command(
    "render",
    description="Map a render.yaml blueprint onto Cloudfall config fragments",
    danger_level="mutating",
    exit_codes=_IMPORT_EXIT_CODES,
    timeout=60,
    supports_raw_payload=True,
    examples=[
        (
            "Import a blueprint for one server",
            "cloudfall import render render.yaml --application crm --server h1",
        ),
    ],
)
def import_render(
    args: ImportBlueprintArgs, _ctx: Ctx, project: ProjectDirectory
) -> ImportedPayload:
    """Write config fragments and environment files from the blueprint."""
    try:
        result = import_render_blueprint(
            project.path / args.blueprint, args.targets(project), args.schemas
        )
    except RenderImportError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return ImportedPayload({**result.as_dict(), "effect": "created"})


def _render_transport(ctx: Ctx) -> Callable[[str, str], object]:
    """Fetch one Render API page through ``ctx.http``."""

    def get(url: str, api_key: str) -> object:
        response = ctx.http.get(
            url,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Accept": "application/json",
            },
        )
        if response.status != HTTPStatus.OK:
            message = f"Render API answered {response.status} for {url}"
            raise RenderImportError(ERROR_API_UNREACHABLE, message)
        return response.json()

    return get


@imports.command(
    "render-api",
    description="Map a live Render workspace onto Cloudfall config via the API",
    danger_level="mutating",
    exit_codes=_IMPORT_EXIT_CODES,
    timeout=300,
    has_network_io=True,
    # Service names, URLs and settings in the answer come from the workspace.
    external=True,
    supports_raw_payload=True,
    examples=[
        (
            "Import a workspace",
            (
                "cloudfall import render-api --api-key-file render.key "
                "--application crm --server h1"
            ),
        ),
    ],
)
def import_render_api_command(
    args: ImportApiArgs, ctx: Ctx, project: ProjectDirectory
) -> ImportedApiPayload:
    """Read the workspace page by page and write config fragments from it."""
    try:
        client = HttpRenderApiClient(
            api_key=read_api_key(project.path / args.api_key_file),
            base_url=args.api_url,
            transport=_render_transport(ctx),
        )
        result = import_render_api(client, args.targets(project), args.schemas)
    except RenderImportError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return ImportedApiPayload({**result.as_dict(), "effect": "created"})
