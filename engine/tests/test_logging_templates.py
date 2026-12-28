"""Logging configuration template tests."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import cast

import pytest
import yaml
from cloudfall.inventory import PlatformInventory
from cloudfall.validation import validate_config
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
EXAMPLES = ROOT / "config" / "examples"
BACKEND_TEMPLATES = (
    ROOT / "engine" / "ansible" / "roles" / "cloudfall_logging_backend" / "templates"
)
COLLECTOR_TEMPLATES = (
    ROOT / "engine" / "ansible" / "roles" / "cloudfall_logging_collector" / "templates"
)


def _logging_stack() -> dict[str, object]:
    inventory = PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))
    assert len(inventory.logging_stacks) == 1
    return inventory.logging_stacks[0].as_dict()


def _services() -> list[dict[str, object]]:
    inventory = PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))
    assert len(inventory.services) == 2
    return [service.as_dict() for service in inventory.services]


def _alert_rules() -> list[dict[str, object]]:
    inventory = PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))
    return [
        rule.as_dict()
        for rule in inventory.alert_rules
        if rule.resource_id.value == "postgresql-down"
    ]


def _render(directory: Path, name: str, **context: object) -> str:
    environment = Environment(
        loader=FileSystemLoader(directory),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
    )
    return environment.get_template(name).render(**context)


def test_backend_templates_render_safe_endpoints() -> None:
    stack = _logging_stack()
    context = {"cloudfall_logging_backend_stack": stack}

    loki = yaml.safe_load(_render(BACKEND_TEMPLATES, "loki.yaml.j2", **context))
    datasource = yaml.safe_load(
        _render(BACKEND_TEMPLATES, "loki-datasource.yml.j2", **context)
    )
    grafana = _render(BACKEND_TEMPLATES, "grafana.ini.j2", **context)
    gateway = _render(BACKEND_TEMPLATES, "nginx-loki-gateway.conf.j2", **context)
    loki_override = _render(
        BACKEND_TEMPLATES, "loki-systemd-override.conf.j2", **context
    )

    assert loki["server"]["http_listen_address"] == "127.0.0.1"
    assert loki["schema_config"]["configs"][0]["store"] == "tsdb"
    assert loki["limits_config"]["retention_period"] == "720h"
    assert datasource["datasources"][0]["url"] == "http://127.0.0.1:3100"
    assert "$__file{/etc/cloudfall/logging/grafana-admin-password}" in grafana
    assert "ssl_verify_client on;" in gateway
    assert gateway.count("proxy_pass") == 3
    assert "location = /loki/api/v1/push" in gateway
    assert "location = /api/v1/write" in gateway
    assert "location = /api/v1/alerts" in gateway
    assert "limit_except GET" in gateway
    assert "proxy_pass http://127.0.0.1:9090;" in gateway
    assert "location /" in gateway
    assert "-config.file=/etc/loki/cloudfall-operations.yaml" in loki_override


@pytest.mark.parametrize(
    ("listen_address", "listen_line"),
    [
        ("::", "    listen [::]:3101 ssl ipv6only=off;\n"),
        ("0.0.0.0", "    listen 0.0.0.0:3101 ssl;\n"),  # noqa: S104 - a rendered value.
    ],
)
def test_gateway_listens_on_every_address_it_declares(
    listen_address: str, listen_line: str
) -> None:
    # nginx binds [::] to IPv6 alone unless told ipv6only=off, while every
    # collector reaches the gateway at the backend's IPv4 (#908).
    stack = copy.deepcopy(_logging_stack())
    gateway_settings = cast("dict[str, object]", stack["gateway"])
    gateway_settings["listenAddress"] = listen_address

    gateway = _render(
        BACKEND_TEMPLATES,
        "nginx-loki-gateway.conf.j2",
        cloudfall_logging_backend_stack=stack,
    )

    listen_lines = [
        line + "\n"
        for line in gateway.splitlines()
        if line.strip().startswith("listen")
    ]
    assert listen_lines == [listen_line]


def test_backend_metrics_templates_render_loopback_prometheus() -> None:
    stack = _logging_stack()
    context = {"cloudfall_logging_backend_stack": stack}

    prometheus = yaml.safe_load(
        _render(BACKEND_TEMPLATES, "prometheus.yaml.j2", **context)
    )
    defaults = _render(BACKEND_TEMPLATES, "prometheus-defaults.j2", **context)
    datasource = yaml.safe_load(
        _render(BACKEND_TEMPLATES, "prometheus-datasource.yml.j2", **context)
    )

    assert prometheus["global"]["scrape_interval"] == "60s"
    assert prometheus["global"]["evaluation_interval"] == "60s"
    scrape_targets = prometheus["scrape_configs"][0]["static_configs"][0]
    assert scrape_targets["targets"] == ["127.0.0.1:9090"]
    assert "--web.listen-address=127.0.0.1:9090" in defaults
    assert "--web.enable-remote-write-receiver" in defaults
    assert "--storage.tsdb.retention.time=360h" in defaults
    assert "--storage.tsdb.path=/var/lib/prometheus-cloudfall" in defaults
    assert "--config.file=/etc/prometheus/cloudfall.yaml" in defaults
    assert datasource["datasources"][0]["url"] == "http://127.0.0.1:9090"
    assert datasource["datasources"][0]["isDefault"] is False


def test_collector_template_renders_mtls_and_bounded_labels() -> None:
    stack = _logging_stack()
    rendered = _render(
        COLLECTOR_TEMPLATES,
        "config.alloy.j2",
        cloudfall_logging_collector_stack=stack,
        cloudfall_server_id="h1",
    )
    override = _render(
        COLLECTOR_TEMPLATES,
        "alloy-systemd-override.conf.j2",
        cloudfall_logging_collector_stack=stack,
        cloudfall_server_id="h1",
    )

    assert 'url = "https://logs.example.internal:3101/loki/api/v1/push"' in rendered
    assert 'url = "https://logs.example.internal:3101/api/v1/write"' in rendered
    assert 'prometheus.exporter.unix "host"' in rendered
    assert 'scrape_interval = "60s"' in rendered
    assert 'server_name = "logs.example.internal"' in rendered
    assert rendered.count('min_version = "TLS12"') == 2
    assert rendered.count('environment = "production"') == 2
    assert rendered.count('server      = "h1"') == 2
    assert '"application"  = "crm"' in rendered
    assert '"component" = "crm-backend"' in rendered
    assert "request_id" not in rendered
    assert "/etc/alloy/cloudfall.alloy" in override
    assert "--storage.path=/var/lib/alloy/data" in override


def test_backend_rules_template_renders_declared_alerts() -> None:
    rules = yaml.safe_load(
        _render(
            BACKEND_TEMPLATES,
            "prometheus-rules.yaml.j2",
            cloudfall_alert_rules=_alert_rules(),
        )
    )

    assert len(rules["groups"]) == 1
    group = rules["groups"][0]
    assert group["name"] == "cloudfall"
    assert len(group["rules"]) == 1
    rule = group["rules"][0]
    assert rule["alert"] == "postgresql_down"
    assert rule["expr"] == 'pg_up{service="postgresql-main"} == 0'
    assert rule["for"] == "1m"
    assert rule["labels"] == {
        "severity": "critical",
        "environment": "production",
        "cloudfall_rule": "postgresql-down",
    }
    assert rule["annotations"]["summary"] == (
        "PostgreSQL postgresql-main is not answering its exporter"
    )


def test_backend_rules_template_renders_empty_groups_without_rules() -> None:
    rules = yaml.safe_load(
        _render(
            BACKEND_TEMPLATES,
            "prometheus-rules.yaml.j2",
            cloudfall_alert_rules=[],
        )
    )

    assert rules == {"groups": []}


def test_backend_prometheus_config_references_the_rules_file() -> None:
    stack = _logging_stack()
    prometheus = yaml.safe_load(
        _render(
            BACKEND_TEMPLATES,
            "prometheus.yaml.j2",
            cloudfall_logging_backend_stack=stack,
        )
    )

    assert prometheus["rule_files"] == ["/etc/prometheus/cloudfall-rules.yaml"]


def test_backend_alertmanager_template_renders_declared_receivers() -> None:
    stack = _logging_stack()
    context = {"cloudfall_logging_backend_stack": stack}

    alertmanager = yaml.safe_load(
        _render(BACKEND_TEMPLATES, "alertmanager.yaml.j2", **context)
    )
    defaults = _render(BACKEND_TEMPLATES, "alertmanager-defaults.j2", **context)

    assert alertmanager["route"]["receiver"] == "cloudfall"
    assert alertmanager["route"]["group_by"] == ["alertname", "environment"]
    assert len(alertmanager["receivers"]) == 1
    receiver = alertmanager["receivers"][0]
    assert receiver["name"] == "cloudfall"
    assert receiver["webhook_configs"] == [
        {"url": "https://hooks.example.internal/cloudfall"}
    ]
    assert receiver["email_configs"] == [
        {
            "to": "oncall@example.internal",
            "from": "alerts@example.internal",
            "smarthost": "smtp.example.internal:587",
            "auth_username": "alerts@example.internal",
            "auth_password_file": "/etc/cloudfall/logging/smtp-password",
        }
    ]
    assert "--web.listen-address=127.0.0.1:9093" in defaults
    assert "--cluster.listen-address=" in defaults
    assert "--config.file=/etc/prometheus/cloudfall-alertmanager.yaml" in defaults


def test_backend_prometheus_config_targets_declared_alertmanager() -> None:
    stack = _logging_stack()
    prometheus = yaml.safe_load(
        _render(
            BACKEND_TEMPLATES,
            "prometheus.yaml.j2",
            cloudfall_logging_backend_stack=stack,
        )
    )

    alertmanagers = prometheus["alerting"]["alertmanagers"]
    assert alertmanagers == [{"static_configs": [{"targets": ["127.0.0.1:9093"]}]}]


def test_backend_prometheus_config_omits_alerting_when_undeclared() -> None:
    stack = {key: value for key, value in _logging_stack().items() if key != "alerting"}
    prometheus = yaml.safe_load(
        _render(
            BACKEND_TEMPLATES,
            "prometheus.yaml.j2",
            cloudfall_logging_backend_stack=stack,
        )
    )

    assert "alerting" not in prometheus


def test_collector_template_renders_postgres_exporter_for_declared_metrics() -> None:
    stack = _logging_stack()
    services = _services()
    rendered = _render(
        COLLECTOR_TEMPLATES,
        "config.alloy.j2",
        cloudfall_logging_collector_stack=stack,
        cloudfall_server_id="h1",
        cloudfall_services=services,
        cloudfall_logging_collector_metrics_role="alloy",
    )

    assert 'prometheus.exporter.postgres "postgresql_main"' in rendered
    assert (
        '"postgresql://alloy@:5432/postgres'
        '?host=/var/run/postgresql&sslmode=disable"' in rendered
    )
    assert 'prometheus.scrape "postgresql_main"' in rendered
    assert "forward_to      = [prometheus.relabel.postgresql_main.receiver]" in rendered
    assert 'replacement  = "postgresql-main"' in rendered
    assert 'prometheus.exporter.redis "redis_cache"' in rendered
    assert 'redis_addr = "127.0.0.1:6379"' in rendered
    assert "targets         = prometheus.exporter.redis.redis_cache.targets" in rendered
    assert 'replacement  = "redis-cache"' in rendered
    assert "password" not in rendered


def test_collector_template_skips_postgres_exporter_without_metrics() -> None:
    stack = _logging_stack()
    services = _services()
    undeclared = [
        {key: value for key, value in service.items() if key != "metrics"}
        for service in services
    ]
    rendered = _render(
        COLLECTOR_TEMPLATES,
        "config.alloy.j2",
        cloudfall_logging_collector_stack=stack,
        cloudfall_server_id="h1",
        cloudfall_services=undeclared,
        cloudfall_logging_collector_metrics_role="alloy",
    )

    assert "prometheus.exporter.postgres" not in rendered
    assert "prometheus.exporter.redis" not in rendered


# Alloy's prometheus.scrape timeout when the block sets none
ALLOY_DEFAULT_SCRAPE_TIMEOUT = "10s"


def _scrape_blocks(rendered: str) -> list[str]:
    """Return every top-level ``prometheus.scrape`` block of an Alloy config."""
    blocks = []
    start = rendered.find("\nprometheus.scrape ")
    while start != -1:
        end = rendered.index("\n}\n", start)
        blocks.append(rendered[start + 1 : end + 2])
        start = rendered.find("\nprometheus.scrape ", end)
    return blocks


def _setting(block: str, name: str) -> str | None:
    for line in block.splitlines():
        key, _, value = line.strip().partition(" = ")
        if key.strip() == name:
            return value.strip().strip('"')
    return None


@pytest.mark.parametrize(
    ("interval", "timeout"),
    [(5, "5s"), (9, "9s"), (10, "10s"), (60, "10s")],
)
def test_collector_scrape_timeout_never_exceeds_the_interval(
    interval: int, timeout: str
) -> None:
    """Alloy refuses a scrape whose timeout is longer than its interval (#705)."""
    stack = copy.deepcopy(_logging_stack())
    metrics = cast("dict[str, dict[str, object]]", stack["metrics"])
    metrics["collection"]["intervalSeconds"] = interval
    telemetry = {
        "scrapes": [
            {
                "application": "crm",
                "component": "crm-backend",
                "port": 9464,
                "path": "/metrics",
            }
        ],
        "journals": [],
        "files": [],
    }
    rendered = _render(
        COLLECTOR_TEMPLATES,
        "config.alloy.j2",
        cloudfall_logging_collector_stack=stack,
        cloudfall_server_id="h1",
        cloudfall_services=_services(),
        cloudfall_logging_collector_metrics_role="alloy",
        cloudfall_logging_telemetry=telemetry,
    )

    blocks = _scrape_blocks(rendered)
    assert [block.splitlines()[0] for block in blocks] == [
        'prometheus.scrape "host" {',
        'prometheus.scrape "component__crm_backend" {',
        'prometheus.scrape "postgresql_main" {',
        'prometheus.scrape "redis_cache" {',
    ]
    for block in blocks:
        assert _setting(block, "scrape_interval") == f"{interval}s"
        effective = _setting(block, "scrape_timeout") or ALLOY_DEFAULT_SCRAPE_TIMEOUT
        assert effective == timeout, block
