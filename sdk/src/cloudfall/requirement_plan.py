"""Each requirement's state in the plan, read without touching a host (S-011-2).

The plan without ``--yes`` reads the project and each server's last
observation (``cloudfall observe``), never the host itself, and writes
nothing. A secret's state comes from the store's key names. A volume, a
port, a certificate or a package pin needs the host's state, so it comes
from the observation: the state the deploy would act on if the host is
still as observed. The gateway DNS name comes from the hosts-file pins each
collector's observation records. A server with no observation, or an observation without
that evidence, leaves the requirement ``unchecked``. Each server says when
its observation was taken and whether it is stale, so a person approving the
plan sees which states rest on old evidence.

States use the deploy's own words: ``will-create``, ``will-grow`` and
``met`` for what ``--yes`` reports as a volume's ``create``, ``grow`` and
``keep``, and a certificate's ``met``, ``will-create``, ``will-renew`` and
``foreign``. A certificate counts as the project CA's when the CA is stored
and the certificate names it as issuer; ``--yes`` then checks the signature.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from cloudfall.audit import (
    inbound_entries,
    parse_managed_firewall_table,
    source_restricted_rules,
)
from cloudfall.domain import ResourceKind
from cloudfall.inventory import logging_gateway_address
from cloudfall.observation import ObservationSet, load_observations
from cloudfall.operations import STALE_OBSERVATION_AFTER
from cloudfall.pki import ca_name, ca_reference, certificate_state
from cloudfall.requirements import (
    CertificateRequirement,
    DnsNameRequirement,
    PackageRequirement,
    PortRequirement,
    RequirementOwner,
    RequirementState,
    SecretRequirement,
    StateBasis,
    VolumeRequirement,
)
from cloudfall.volumes import parse_logical_volumes

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

    from cryptography import x509

    from cloudfall.domain import ResourceId
    from cloudfall.inventory import PlatformInventory, ServerInventory
    from cloudfall.observation import ObservedServerSnapshot
    from cloudfall.requirements import Requirement, ServerRequirements
    from cloudfall.secret_store import SecretStore

type _Stated = tuple[RequirementState, StateBasis]
_UNOBSERVED: _Stated = (RequirementState.UNCHECKED, StateBasis.UNOBSERVED)


def plan_observations(directory: Path, schemas: Path) -> ObservationSet:
    """Load the snapshots ``observe`` wrote; none when it has not run yet.

    A snapshot that is there but invalid fails as ``load_observations`` fails.
    """
    if not directory.is_dir():
        return ObservationSet.empty()
    return load_observations(directory, schemas)


@dataclass(frozen=True, slots=True)
class _Sources:
    """What every requirement's state is read from, besides its observation."""

    inventory: PlatformInventory
    store: SecretStore
    environments: Mapping[RequirementOwner, ResourceId]
    observations: ObservationSet
    now: datetime


def planned_states(
    inventory: PlatformInventory,
    servers: Iterable[ServerRequirements],
    store: SecretStore,
    observations: ObservationSet,
    now: datetime,
) -> list[dict[str, object]]:
    """Serialize every server's requirements with their state and its basis.

    Each server carries ``observation``: the snapshot's file, when it was
    taken and whether it is older than ``STALE_OBSERVATION_AFTER``, or
    ``None`` when there is none.
    """
    by_id = {server.resource_id: server for server in inventory.servers}
    sources = _Sources(
        inventory, store, _owner_environments(inventory), observations, now
    )
    answered: list[dict[str, object]] = []
    for server in servers:
        snapshot = observations.for_server(server.server_id)
        items: list[dict[str, object]] = []
        for requirement in server.requirements:
            state, basis = _state(
                requirement, by_id[server.server_id], snapshot, sources
            )
            items.append(
                {**requirement.as_dict(), "state": state.value, "basis": basis.value}
            )
        answered.append(
            {
                "server": server.server_id.value,
                "requirements": items,
                "observation": _observation(snapshot, now),
            }
        )
    return answered


def _observation(
    snapshot: ObservedServerSnapshot | None, now: datetime
) -> dict[str, object] | None:
    if snapshot is None:
        return None
    observed_at = str(snapshot.spec["observedAt"])
    return {
        "source": str(snapshot.source),
        "observedAt": observed_at,
        "stale": now - datetime.fromisoformat(observed_at) > STALE_OBSERVATION_AFTER,
    }


def _owner_environments(
    inventory: PlatformInventory,
) -> dict[RequirementOwner, ResourceId]:
    """Return the environment, so the CA, of each resource that owns certificates."""
    environments = {
        RequirementOwner(ResourceKind.LOGGING_STACK, stack.resource_id): (
            stack.environment
        )
        for stack in inventory.logging_stacks
    }
    environments.update(
        {
            RequirementOwner(ResourceKind.SERVICE, service.resource_id): (
                service.environment
            )
            for service in inventory.services
        }
    )
    return environments


def _state(
    requirement: Requirement,
    server: ServerInventory,
    snapshot: ObservedServerSnapshot | None,
    sources: _Sources,
) -> _Stated:
    spec = requirement.spec
    if isinstance(spec, SecretRequirement):
        return sources.store.state(spec), StateBasis.PROJECT
    if isinstance(spec, PortRequirement):
        return _port_state(spec, server, sources.inventory, snapshot)
    if isinstance(spec, DnsNameRequirement):
        return _dns_name_state(spec, requirement.owner, sources)
    if snapshot is None:
        return _UNOBSERVED
    return _host_state(requirement, snapshot, sources)


def _host_state(
    requirement: Requirement, snapshot: ObservedServerSnapshot, sources: _Sources
) -> _Stated:
    """State a requirement from its own server's observation alone."""
    spec = requirement.spec
    if isinstance(spec, VolumeRequirement):
        return _volume_state(spec, snapshot)
    if isinstance(spec, CertificateRequirement):
        return _certificate_state(
            spec, snapshot, sources.environments[requirement.owner], sources
        )
    if isinstance(spec, PackageRequirement):
        return _package_state(spec, snapshot)
    message = f"no observation states a {spec.requirement_type.value} requirement"
    raise TypeError(message)


def _port_state(
    spec: PortRequirement,
    server: ServerInventory,
    inventory: PlatformInventory,
    snapshot: ObservedServerSnapshot | None,
) -> _Stated:
    """Compare the rules the firewall would gain with the observed ruleset.

    No rule to add (no firewall, the port open to everyone already, or every
    source on this server) is ``met`` from the project alone.
    """
    wanted = {
        entry
        for rule in source_restricted_rules(server, inventory)
        if rule.port == spec.port and rule.protocol == spec.protocol
        for entry in inbound_entries(rule)
    }
    if not wanted:
        return RequirementState.MET, StateBasis.PROJECT
    if snapshot is None:
        return _UNOBSERVED
    evidence = snapshot.spec.get("firewall")
    raw = evidence.get("managedTableJson") if isinstance(evidence, dict) else None
    if not isinstance(raw, str):
        return _UNOBSERVED
    table = parse_managed_firewall_table(raw)
    held = set() if table is None else set(table.allowed_inbound)
    state = RequirementState.MET if wanted <= held else RequirementState.WILL_CREATE
    return state, StateBasis.OBSERVATION


def _dns_name_state(
    spec: DnsNameRequirement, owner: RequirementOwner, sources: _Sources
) -> _Stated:
    """Compare the pin each collector's hosts file holds with the one it needs.

    The DNS provider pins the name on every collector that knows the
    backend's address, replacing a line for it to another address. Each
    ``managedEntries`` entry holds a name a marked line pins, with the
    address the resolver may use: read from every uncommented line naming it
    (in any case, marked or not), the pin's address when all agree, else the
    first that differs, so a stale unmarked line leaves the pin not held.
    Each pin held is ``met``, any missing one ``will-create``. A collector
    with no observation, or one taken before ``inspect`` read the hosts file,
    leaves the name ``unchecked``, as does a name no collector pins: DNS
    resolves it, which no observation reads.
    """
    inventory = sources.inventory
    stack = {
        RequirementOwner(ResourceKind.LOGGING_STACK, item.resource_id): item
        for item in inventory.logging_stacks
    }[owner]
    pins = [
        (collector, address)
        for collector in stack.collectors.server_ids
        if (address := logging_gateway_address(stack, collector, inventory.servers))
        is not None
    ]
    if not pins:
        return _UNOBSERVED
    every_pin_held = True
    for collector, address in pins:
        snapshot = sources.observations.for_server(collector)
        evidence = None if snapshot is None else snapshot.spec.get("hostsFile")
        if not isinstance(evidence, dict):
            return _UNOBSERVED
        held = {
            (str(entry["address"]), str(entry["name"]))
            for entry in evidence["managedEntries"]
        }
        every_pin_held = every_pin_held and (address, spec.hostname.value) in held
    state = RequirementState.MET if every_pin_held else RequirementState.WILL_CREATE
    return state, StateBasis.OBSERVATION


def _volume_state(spec: VolumeRequirement, snapshot: ObservedServerSnapshot) -> _Stated:
    evidence = snapshot.spec.get("volumes")
    report = evidence.get("lvsJson") if isinstance(evidence, dict) else None
    if not isinstance(report, str):
        return _UNOBSERVED
    held = parse_logical_volumes(report).get(
        f"{spec.pool.volume_group.value}/{spec.logical_volume}"
    )
    if held is None:
        return RequirementState.WILL_CREATE, StateBasis.OBSERVATION
    size = held["sizeBytes"]
    if not isinstance(size, int):
        message = f"the observed size of {spec.logical_volume} is not an integer"
        raise TypeError(message)
    state = (
        RequirementState.WILL_GROW
        if size < spec.minimum_size.value
        else RequirementState.MET
    )
    return state, StateBasis.OBSERVATION


def _certificate_state(
    spec: CertificateRequirement,
    snapshot: ObservedServerSnapshot,
    environment: ResourceId,
    sources: _Sources,
) -> _Stated:
    raw = snapshot.spec.get("certificates")
    evidence = {
        str(item["name"]): item
        for item in (raw if isinstance(raw, list) else [])
        if isinstance(item, dict)
    }
    entry = evidence.get(spec.name.value)
    if entry is None:
        return _UNOBSERVED
    pem = entry.get("certificate")
    ca_stored = sources.store.holds(ca_reference(environment))
    issuer = ca_name(environment)

    def issued(held: x509.Certificate) -> bool:
        return ca_stored and held.issuer == issuer

    state = certificate_state(
        pem if isinstance(pem, str) else None, spec, sources.now, issued
    )
    return RequirementState(state.value), StateBasis.OBSERVATION


def _package_state(
    spec: PackageRequirement, snapshot: ObservedServerSnapshot
) -> _Stated:
    raw = snapshot.spec.get("packages")
    versions = {
        str(item.get("version"))
        for item in (raw if isinstance(raw, list) else [])
        if isinstance(item, dict) and item.get("name") == spec.package.value
    }
    state = (
        RequirementState.MET
        if spec.version.value in versions
        else RequirementState.WILL_CREATE
    )
    return state, StateBasis.OBSERVATION
