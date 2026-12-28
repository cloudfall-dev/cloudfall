# S-011: Host requirements, satisfied by Cloudfall

status: approved
serves: G-1, G-3

## Problem

A workload that Cloudfall deploys needs things from its host that the workload's own role
does not create, and today a person prepares each of them by hand before the first converge.
`LoggingStack` is the sharpest case (`docs/logging-service-guide.md`, steps 1 and 2):

| Need | Today |
|---|---|
| A data volume for Loki and one for Prometheus, sized, on the right disk, mounted before the unit starts | made by hand (`lvcreate`, `mkfs`, fstab, `RequiresMountsFor`); the role only checks that the path exists |
| The gateway port open to the collector hosts | added by hand to the `Baseline` firewall, open to everyone |
| A private CA, a gateway certificate, a client certificate per collector | made with the operator's own PKI and copied to `/etc/cloudfall/logging/`; the role refuses to run without them |
| The Grafana admin password, the SMTP password of the alert receiver | written by hand to files on the backend host |
| A DNS name for the gateway | created by hand in the DNS provider |
| Package versions that exist for the host's Debian release | checked by hand with `apt-cache policy` |
| A migration guard that fits the host | only `parallel` with `preserveLegacyAgents: true` exists, which means nothing on a host with no legacy agents |

The same gaps return for every `Service` with data (PostgreSQL, Garage) and for any future
platform workload. The result: "Cloudfall prepared this server" does not mean "Cloudfall can
deploy onto it". cloudfall-dev/cloudfall#201 covers declaring volumes in `Baseline`; this spec
covers the other half: a workload says what it needs, and Cloudfall provides it.

## Behaviour

### Requirements

A workload kind (`LoggingStack`, `Service`, later `Component`) yields a list of
**requirements** per server it lands on. Most come from the kind itself, so a resource
declares nothing extra; a resource may override sizes and placement.

| Requirement type | Says | Example from `LoggingStack` |
|---|---|---|
| `volume` | name, minimum size, `mirrored` or `expendable`, mount path, owner, the units that need it | `loki`, 10G, expendable, `/srv/storage/loki`, `loki.service` |
| `port` | port, protocol, the servers or CIDRs allowed in | 3101/tcp from every collector server |
| `secret` | name, how it is produced (`generate` or `input`), the file it lands in, owner and mode | Grafana admin password, `generate`; SMTP password, `input` |
| `certificate` | the CA it chains to, subject names, usage (`server` or `client`), the paths of the certificate and key | gateway certificate for the gateway name; one client certificate per collector |
| `dns-name` | a name and the server it points to | the gateway name |
| `package` | name and pinned version, checked against the host's release | `loki=3.7.7`, `alloy=1.19.2-1` |

A resource may override what the kind yields, for example:

```yaml
spec:
  backend:
    storage:
      volume: { size: 50G, placement: expendable }
```

### Providers

Each requirement type has a **provider**: a unit with `check`, `apply` and `audit` that runs
before the workload's role. Providers are how Cloudfall stays a plugin system: a new
requirement type is a new provider, not new code in every role. v1 ships these built-in:

- `volume`: LVM inside the storage pools a `Baseline` declares (#201). `mirrored` becomes a
  raid1 LV over two PVs, `expendable` a linear LV on the PV the pool names. It creates the LV,
  the filesystem, an fstab line by UUID with `nofail`, the mount, the owner, and a
  `RequiresMountsFor` drop-in for every unit named. It only takes free space, never shrinks,
  and grows an LV that is smaller than the requirement (`lvextend -r`)
- `port`: one nftables rule per source, rendered into the firewall the baseline already
  owns, scoped to the declared sources; never `0.0.0.0/0` unless the resource says so
- `secret`: `generate` makes a random value of the declared length and stores it
  sops-encrypted in the project's `secrets/`, so it survives a rebuild; `input` reads the value
  once, at a terminal, with echo off, and stores it the same way. Either way the value then
  lands on the host as the declared file
- `certificate`: a project CA whose key lives sops-encrypted in `secrets/`. Each host makes its
  own key and a CSR; the CLI signs the CSR and installs the certificate, so private keys of
  hosts never leave them. A certificate within 30 days of expiry is renewed on converge
- `dns-name`: the project's DNS provider when one is declared (Cloudflare first); otherwise a
  name derived from the server's hostname, when the backend and the gateway share a host
- `package`: checks each pinned version against the host's APT sources in check mode, so a
  missing version fails the plan, not the converge

### When it runs, and who approves

- `config validate` resolves every requirement and fails on one no provider can meet: no
  storage pool with enough free space declared, a port that collides with another workload, a
  `dns-name` with no provider and no derivable name
- Check mode (the plan without `--yes`, or `operations propose`) lists every requirement per
  server with its state: `met`, `will create`, `will grow`, `needs input`. That plan is what a
  person approves; the gates of AGENTS.md do not change
- Converge runs the providers first, then the workload's role. The role keeps checking its
  preconditions, so a provider bug still stops it before it mutates
- `audit` checks every requirement as declared: the LV exists with its type and size, the
  mount is active, the rule is in the ruleset, the certificate chains to the project CA and is
  not near expiry
- Off a terminal (an agent, CI), a requirement in `needs input` stops the command with exit 4
  and `error.context.code` `INPUT_REQUIRED` (the CLI framework's code for an answer no one can
  give; `PERSON_REQUIRED` shares exit 4, so branch on the code), naming each missing input and the command a person
  runs to supply it (`cloudfall secrets input <ref>`). Nothing else stops for input

### LoggingStack, the first consumer

- The kind yields: two `volume`s (Loki, Prometheus), one `port` (the gateway, from every
  collector server; none when the only collector is the backend host), the CA and the
  certificates, the Grafana password (`generate`), the SMTP password or webhook URL of each
  receiver (`input`), the gateway `dns-name`, and its `package` pins
- `migration.mode` gains `none` for hosts with no legacy agents; `parallel` keeps its guard
- A project that still provides the files by hand keeps working: a requirement whose file
  already exists and passes the role's checks is `met`, and nothing overwrites it
- A gateway certificate provided by hand keeps its client CA file (`gateway.tls.clientCaPath`)
  too: the deploy never writes it. When the deploy would sign a collector certificate and that
  file holds no certificate with the project CA's subject and public key (a bundle may hold
  several CAs; any match counts), or is absent, the deploy stops before any file is staged or
  copied, with `error.context.code` `logging_gateway_client_ca_untrusted`, naming the server,
  the file, the project CA's subject and SHA-256 fingerprint, and the command that prints it.
  The operator appends the project CA to that file and deploys again. Collector certificates
  all provided by hand need nothing signed, so nothing is checked (cloudfall-dev/cloudfall#797)
- After this, deploying a stack onto a server that `cloudfall add server` plus `baseline`
  prepared needs: the `LoggingStack` resource, a storage pool in the baseline, and the
  inputs Cloudfall cannot generate

## Acceptance criteria

- S-011-1: A project with one `Server` whose baseline declares a storage pool, and a
  `LoggingStack` with that server as backend and only collector, `migration.mode: none`, and no
  files under `/etc/cloudfall/logging/`, passes `cloudfall config validate` with exit 0
- S-011-2: The plan of S-011-1 lists, per requirement, its type, its target and the state
  `will create`; the Grafana password shows `will create`, an SMTP receiver password shows
  `needs input`
- S-011-3: The same plan run off a terminal exits 4 with `INPUT_REQUIRED`, and
  `error.context` names the SMTP password reference and the command that supplies it
- S-011-4: After the input is supplied and the stack converges on a fresh Debian 13 host
  prepared by `bootstrap` and `baseline`, Loki and Prometheus write to their own LVs
  (`findmnt`), each unit carries `RequiresMountsFor` for its mount, and the end-to-end checks
  of `docs/logging-service-guide.md` step 6 pass, with no step done by hand
- S-011-5: A second converge changes nothing (`changed=0` for providers and roles)
- S-011-6: With a second server as collector, the backend's ruleset admits the gateway port
  from that server's addresses only, and the collector's client certificate chains to the
  project CA; no host private key exists in the project or in any command output
- S-011-7: `cloudfall audit` reports drift when a requirement's LV is unmounted, when the
  gateway rule is removed, and when the gateway certificate expires within 30 days
- S-011-8: A requirement no provider can meet (pool too small, port taken by another
  workload) fails `config validate` with `CONFIG_INVALID` and a code naming the requirement
- S-011-9: A secret value, generated or input, appears in none of the rendered inventory,
  playbook output, command answers or receipts; answers name the reference and its SHA-256
- S-011-10: A `LoggingStack` whose files were provided by hand before this change converges
  with every such requirement `met` and no file rewritten

## Out of scope

- Declaring storage pools, VGs and PVs in `Baseline`: cloudfall-dev/cloudfall#201. This spec
  consumes that declaration
- Third-party providers loaded from outside the package. v1 keeps the provider interface
  internal and documented; loading external ones is a later spec
- High availability of the logging backend
- Requirements of `Component` (application code): same mechanism, a later spec

## Decisions relied on

- none

## Issues

Feature issue cloudfall-dev/cloudfall#213. The spec was built in slices without build issues,
by cloudfall-dev/cloudfall#203, #204, #205, #208, #210, #211, #212, #215, #234 and #238, with
volumes through S-014 (#248, #249, #253), and proven live in #262; the build issue below names
a test for every criterion and adds the S-011-8 port refusal. S-011-2 and S-011-10 hold only
in part (see Verification), so the spec stays approved: each has its own issue under #213
(#785 and #787), and the spec reads built when they land. S-011-3's command in
`error.context` landed with #786.

- cloudfall-dev/cloudfall#653: S-011-1, S-011-2, S-011-3, S-011-4, S-011-5, S-011-6, S-011-7, S-011-8, S-011-9, S-011-10

## Verification

Proving run on two Debian 13 hosts, 2026-11-13 (`docs/proving-runs/2026-11-13-hetzner-s011.md`):
S-011-1, S-011-2, S-011-4, S-011-5, S-011-6 and S-011-9 held live, and S-011-7 for volumes;
S-011-3, S-011-8, S-011-10 and S-011-7 for ports and expiring certificates rest on unit tests.
S-011-2 and S-011-10 hold only in part, as their lines below say; each has its own issue under
#213. Per criterion:

- S-011-1: held live, the proving run's project validated; `test_s011_1_a_single_host_stack_with_a_pool_validates`
  runs `config validate` on the examples cut to one server as backend and only collector,
  `migration.mode: none` and one storage pool, exit 0
- S-011-2: held live, the plan listed every requirement per server, `grafana-admin-password` as
  `will-create` and the SMTP password as `needs-input`;
  `test_s011_2_the_plan_lists_each_requirement_with_its_state` on the S-011-1 project. The plan
  reads the project only, so a secret has its state there and a host-side type (volume,
  certificate, package, DNS name) says `unchecked`; `logging deploy --yes` then reports each
  certificate as `will-create` and each volume as `create`. Holds in part: the criterion asks
  the plan itself for a state per requirement
- S-011-3: unit tests only, `test_s011_3_the_plan_off_a_terminal_names_the_input_and_its_command`
  on the S-011-1 project: `logging deploy --yes` off a terminal exits 4, `error.context.code`
  `INPUT_REQUIRED` and `error.context.missing` names `smtp-password-operations-email`; and
  `test_s011_3_off_a_terminal_the_refusal_names_each_input_and_its_command`
  (cloudfall-dev/cloudfall#786): `error.context.inputs` gives each missing name beside the
  `cloudfall secrets input <name> --owner <owner>` call that supplies it, and each call, run as
  named, supplies it; not exercised live
- S-011-4: held live, every provider met its requirement on a fresh Debian 13 host with no step
  by hand, Loki and Prometheus on their own LVs with `RequiresMountsFor`, logs and metrics from
  both hosts reached the backend; on the controller, `test_the_deploy_generates_stages_and_removes_each_secret`
  and `test_s014_4_missing_volumes_are_created_linear_on_primary`
- S-011-5: held live, the second deploy kept both volumes, found all three certificates `met`,
  generated nothing and restarted no unit; `test_the_role_delivers_a_missing_file_and_keeps_an_existing_one`
  and `test_the_role_pins_the_name_once_and_keeps_other_lines` (`changed=0` on the second run),
  `test_the_state_of_a_held_certificate` and `test_s014_5_an_existing_volume_is_kept_grown_but_never_shrunk`
- S-011-6: held live, nftables admitted tcp/3101 only from the collector's IPv4 and IPv6
  network, `openssl verify` passed every certificate against the project CA, and no key left
  its host; `test_the_gateway_opens_to_the_remote_collector_networks`,
  `test_a_signed_certificate_carries_only_what_the_requirement_grants` and
  `test_hosts_make_their_own_keys_and_hand_over_requests_only`
- S-011-7: volumes held live, `volume.loki` drift once its LV was unmounted
  (`test_s014_8_unmounted_without_a_mapper_path_is_drift`); a removed gateway rule and a
  certificate within 30 days of expiry rest on observation fixtures,
  `test_a_removed_gateway_rule_is_drift`, `test_a_certificate_within_30_days_of_expiry_is_drift`
  and `test_the_state_of_a_held_certificate`
- S-011-8: unit tests only. A port taken by another workload:
  `test_s011_8_a_gateway_port_another_service_takes_is_refused` (`logging_gateway_port_taken`,
  a `Service` on the backend listening on the gateway port) and
  `test_a_collector_with_no_ip_is_refused_behind_a_firewall`
  (`logging_gateway_collector_unaddressed`). A pool that cannot hold a volume:
  `config validate` refuses a volume with no pool or an unknown one
  (`test_s014_2_a_backend_baseline_without_pools_is_refused`,
  `test_s014_2_an_unknown_pool_is_refused`); free space is the host's to know, so a pool with
  too few free extents is refused on the host before any change (S-014-7,
  `test_s014_7_too_little_free_space_is_refused`), not by `config validate`
- S-011-9: held live, answers named keys and SHA-256 only; `test_s011_9_secret_values_stay_in_the_store`
  (no value in any answer, the rendered inventory or any project file outside `secrets/`, and
  the SHA-256 of each value in the answers) and `test_the_role_delivers_a_missing_file_and_keeps_an_existing_one`
  (no value in the playbook output)
- S-011-10: unit tests only. A file already on the host is kept
  (`test_the_role_delivers_a_missing_file_and_keeps_an_existing_one`), so is a host key
  (`test_hosts_make_their_own_keys_and_hand_over_requests_only`), and a certificate the operator's
  own CA or the project CA signed is `foreign` or `met` and staged for no copy
  (`test_s011_10_a_hand_provided_certificate_is_kept`). An `input` secret the host already holds
  still needs a value in the store before `logging deploy --yes` runs, which the role then does
  not copy over the file. Holds in part: no file is rewritten, but a certificate from the
  operator's own CA reads `foreign`, not `met`, and such an `input` secret stops the deploy with
  `INPUT_REQUIRED`. A hand-provided gateway's client CA file is never written: a deploy that
  would sign a collector certificate it does not trust stops before anything is staged
  (`test_an_untrusting_hand_provided_client_ca_refuses_before_any_change`), while a bundle
  holding the project CA (`test_a_client_ca_bundle_that_holds_the_project_ca_is_kept`) and
  collectors all provided by hand (`test_hand_provided_collectors_need_no_trust_from_the_client_ca`)
  deploy; the hosts hand over the CA file beside each certificate
  (`test_the_hosts_hand_over_the_ca_file_when_it_exists`, cloudfall-dev/cloudfall#797)

Landed, slice by slice:

- `migration.mode: none` (cloudfall-dev/cloudfall#203), part of S-011-1
- `cloudfall requirements show`: the requirements every declared `LoggingStack` places on its
  servers, by server, read from the project only (cloudfall-dev/cloudfall#204), the listing
  half of S-011-2
- Secrets provider, project side (cloudfall-dev/cloudfall#205): each secret requirement names a
  key in `secrets/<environment>/logging-stacks/<stack>.env`. `requirements show` gives secrets
  their state (`met`, `will-create`, `needs-input`) from key names, which sops keeps in clear,
  and lists in `data.missing` what a person must supply; other types say `unchecked` until
  their provider lands. `cloudfall secrets generate` writes every missing `generate` secret;
  `cloudfall secrets input <name> --owner <id>` takes one `input` secret at a terminal with echo
  off, or through `--value-from-file` / `--value-from-env`, and off a terminal without either
  exits 4 with `INPUT_REQUIRED`. A stored key is never overwritten (exit 6, `CONFLICT`). Part of
  S-011-2 and S-011-9
- `cloudfall logging deploy`: without `--yes` the plan, with each requirement's state; with
  `--yes` it generates the missing generated secrets, stops with exit 4 and
  `error.context.code` `INPUT_REQUIRED` while an input secret is missing (S-011-3), with
  `error.context.inputs` giving each missing name beside the `cloudfall secrets input <name>
  --owner <owner>` call that supplies it (cloudfall-dev/cloudfall#786), then runs
  `logging.yml` with each stored value staged in a `0600` file on the controller; the backend
  role copies it to its host path and keeps a file already there (S-011-10 for secrets). The
  role's delivery tasks ran for real on the controller; the full stack has not run against a
  Debian host
- Certificate provider, controller side: one CA per environment, its key and certificate
  sops-encrypted at `secrets/<environment>/pki/ca.env`, created on first use. It signs only the
  public key of a host's request: names, usage (`serverAuth` or `clientAuth`), a 90-day lifetime
  and `CA:FALSE` come from the requirement, never from the request. A held certificate is `met`,
  `will-renew` within 30 days of expiry or for other names or usage, or `foreign` when another
  CA signed it, and is then kept (part of S-011-6, S-011-7 and S-011-10). Checked with
  `openssl verify` for both purposes
- Certificate provider, host side: `logging deploy --yes` runs `logging-requests.yml`, where each
  host makes the key a requirement names unless it has one (`0600`, `umask 077`) and a signing
  request, and hands the request and any certificate already in place to the controller. The CA
  signs the missing and due ones; `logging.yml` copies each new certificate and the CA to its
  host path, replacing the old certificate, while a `met` or `foreign` one is left as it is.
  The answer lists each certificate's state and whether the CA was created (S-011-6 on the
  controller: no host key reaches the project or an answer). The request playbook and the
  delivery tasks ran for real on the controller; no Debian host yet
- Port provider: the backend's declared firewall gains one rule opening the gateway port to
  each remote collector's addresses only (`network.ipv4/32` and `network.ipv6Cidr`, or the IP
  in `address`), beside the `remoteAccess` rules of S-006; `logging.yml` enforces that firewall
  on the backend before the stack. A stack whose collectors all run on the backend, a baseline
  without a firewall, or one that already opens the port to everyone adds no rule. A remote
  collector with no IP behind a firewall fails `config validate` with
  `logging_gateway_collector_unaddressed` (S-011-6 for ports, S-011-8). Checked on the rendered
  inventory and nftables ruleset; no Debian host yet
- Package provider: both logging roles check every pin right after the Grafana repository is
  in place and before any account, configuration or package changes: `apt-cache madison` must
  offer the pinned version, or the run stops naming the pin and the versions the host offers.
  The check runs on the host, so it comes with `--yes`, not in the plan: the Grafana sources
  are only on the host once a deploy adds them (part of S-011-4). Checked with a stand-in
  `apt-cache`; no Debian host yet
- DNS provider: the gateway name needs no DNS record. Each collector pins it in `/etc/hosts`
  to the backend's IPv4 (from its `network` or an IP `address`), or to `127.0.0.1` on the
  backend itself, replacing any line for that name and keeping the rest; the certificate is for
  that name, so mTLS holds. A backend known only by a hostname leaves the name to DNS. Writing
  records at a DNS provider is not built: Cloudfall holds no DNS credentials today. Checked on
  the rendered inventory and with the task run on a scratch hosts file; no Debian host yet
- Audit: `inspect` reads every certificate a server's requirements name (the certificate, never
  its key) into the observation, and `audit` checks each is there, is for the requirement's names,
  and has more than 30 days left at the observation's own time; a missing one, other names or an
  expiring one is drift, no evidence is unknown. The backend's expected firewall now includes
  the gateway rule, so a deployed stack audits compliant and a removed rule is drift (S-011-7
  for certificates and ports; volumes come with their provider). Checked on observation fixtures
  and with the inspect tasks run on the controller; no Debian host yet
- Plan states (cloudfall-dev/cloudfall#785): without `--yes`, `logging deploy` and `requirements
  show` give every requirement a state and its `basis`, still contacting no server and writing
  nothing. Secrets come from the store's key names (`project`); volumes, ports, certificates and
  package pins from the server's last observation (`observation`, read from `--observed`,
  default `tmp/observed`), in the deploy's words: a volume `will-create`, `will-grow` or `met`
  (the `create`, `grow` and `keep` of `--yes`), a certificate `will-create`, `will-renew`, `met`
  or `foreign`, judged by the stored CA's name as issuer (`--yes` checks the signature), a port
  `met` when the observed ruleset already admits every source or there is nothing to open, a pin
  `met` when that version is installed. Each server names its observation's file and time and
  says `stale` past 24 hours. With no observation, or none of a type, a state is `unchecked`
  (`unobserved`). This replaces the project-only reading and the `unchecked` of the slices
  above
- Gateway name state (cloudfall-dev/cloudfall#795): `inspect` records, as `hostsFile`, the
  `/etc/hosts` lines the DNS provider wrote (those marked `# cloudfall logging gateway`), and
  the plan states the `dns-name` from the observation of every collector that pins it: `met`
  when each pins the name to the address the deploy would write, `will-create` when one lacks
  that pin or pins another address (`observation`). A collector without an observation, or with
  one taken before this evidence existed, leaves it `unchecked` (`unobserved`), as does a name no
  collector pins, which DNS resolves. Staleness shows on each collector's own observation, as
  for the other types. With this, every type of S-011-2 gets its state in the plan. Checked
  with the inspect tasks run on a scratch hosts file and on observation fixtures; no Debian
  host yet
