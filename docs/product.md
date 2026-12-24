# Cloudfall

## Mission

Cloudfall is the operator's record for self-hosted servers run by an AI agent: it says what
the agent may do, verifies every result, and keeps the evidence, so leaving a PaaS needs no
platform team.

## Users

- U-1: Teams leaving a PaaS (Render, Heroku) for servers they own
- U-2: Operators who let an AI agent (Claude Code, Codex, any MCP client) run their fleet
- U-3: Teams already running a fleet with Ansible who want a gate and a record over it

## Goals

- G-1: Host 10 to 100 applications on a small fleet of owned nodes at a fixed cost per node, operated from one management host by an agent. Check: 10 or more applications run on one Cloudfall fleet, operated by an agent. By: 2027-03-31
- G-2: Held: every operation has a verify step and every decision an audit entry; cloudfall why answers from the record alone. Threshold: every operation in the catalog has a verify step and an audit entry. Source: the catalog test in CI
- G-3: A PaaS app moves over with the operational feel kept: health-gated deploys, rollback, monitoring, databases that provably restore. Check: one application moved from Render or Heroku has a health-gated deploy, a rollback, an alert delivered and a passing restore drill on record. By: 2027-03-31
- G-4: Works on the team's own Ansible inventory and config, not only on one Cloudfall set up. Check: deploy, rollback, restart, health, backups and the restore drill run on a team's own Ansible repository with no Cloudfall project (#188 W-2 to W-4). By: 2027-01-31
- G-5: Held: CI on a pull request stays fast enough for an agent to wait on it. Threshold: median at most 3 minutes and p90 at most 10 minutes over the last 14 days, per head commit from its first run's start to its last run's end. Source: pull-request runs of the CI workflow, read by the portfolio's morning brief

## Non-goals

- N-1: Kubernetes, container orchestration, or automatic scheduling
- N-2: Fleet-wide high availability by default
- N-3: Multi-region or multi-provider topology
- N-4: Autoscaling
- N-5: Being the brain: the agent decides; Cloudfall gates, verifies, and records

## Quality bar

- Q-1: Never report success it cannot prove; say unknown instead of guessing
- Q-2: Every server-changing action previews first; declared operations and the operator wait behind a gate the agent does not control, while a project-mode `mcp serve` confirmation is the agent's own until policy decides it (#391)
- Q-3: Configs that validate today keep validating and rendering the same, or the change is a breaking one with a changelog entry
- Q-4: Plain Debian and Ansible; secrets never land in the record
