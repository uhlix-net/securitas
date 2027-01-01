# Changelog

## 0.6.4-beta.3 (unreleased)

### New

- **Rename clusters** under **Settings > Clusters**, including the one Securitas runs in, whose compliance results and
  exceptions move to the new name. Reports show a new name after the next Kubernetes scan.

## 0.6.4-beta.2 (2027-01-01)

### New

- **More than one Kubernetes cluster.** Add clusters under **Settings > Clusters** (test, turn off, remove; tokens
  are encrypted and never shown again), or with `config.extraClusters`. Either makes a Kubernetes scan read Trivy Operator's reports
  from other clusters too, over TLS with a read-only service account (`contrib/kubernetes/securitas-reader.yaml`).
  Each image and CVE shows its cluster, and reports have a cluster filter. A cluster that cannot be read makes the scan
  partial. Compliance checks still cover only the cluster Securitas runs in.

## 0.6.4-beta.1 (2027-01-01)

### New

- **Help > User Guide** (all roles): how to set up targets, how vulnerability and compliance scans run and when
  (with this installation's current schedules), and how Kubernetes scanning with Trivy Operator works.

### Changed

- The About page no longer shows the cluster name.

## 0.6.3 (2026-12-31)

A much smaller set of known vulnerabilities in the image. No changes to the application.

### Changed

- **The image is now built on Alpine** (`python:3.12.16-alpine3.24`, was `python:3.12.16-slim-trixie`). A Trivy
  scan finds 4 CVEs, down from 173. PDF export, the Linux agent download and the user ID (10001) are unchanged.
- If you build your own image on top of this one, use `apk` instead of `apt-get`.

## 0.6.2 (2026-12-24)

An API for automation, CVE exceptions, and a Help menu.

### New

- **API tokens and `/api/v1`.** Automation can now add hosts and start scans without a browser session.
  Admins create tokens under **Settings > API tokens** (or with `python -m securitas token create --name NAME
  --perms target.edit,scan.run` inside the pod, which is how the first one is made). A token carries only the
  permissions it is given (`view`, `target.edit`, `scan.run`), never a role; only its hash is stored and it is shown
  once. Calls use `Authorization: Bearer`, return JSON, ignore cookies (so no CSRF token is needed) and are in the
  audit log as `token:<name>`. Endpoints: `GET /api/v1/targets`, `POST /api/v1/targets` (`platform`, `host`,
  `label`; 201, or 409 when it exists), `DELETE /api/v1/targets/{platform}/{host}` (204, or 404; like the Targets
  page, it keeps past results and deletes the host's server exceptions), `POST /api/v1/scans` (`platforms`; scans every enabled target of those
  platforms) and `GET /api/v1/scans/{id}`. The web forms are unchanged.
- **CVE exceptions.** On a platform's report, **Exceptions** under a CVE has a drop-down per system, like the
  compliance rules: *No exception* or *SERVER EXCEPTION* with a required reason. A system is a **host** (Linux,
  Windows) or an **image with its tag** (Kubernetes, for example `postgres:16.14`), as the report names it. Admins
  set them, everyone can read them (*Vulnerabilities → Exceptions* lists them; admins can remove them there too),
  and every change is in the audit log. They apply when the report is built, so they take effect at once, without a
  rescan: the system shows **Accepted** with its reason; a CVE accepted on every system it was found on is no longer
  a priority, leaves the priority, severity and home counts, moves to the end of the list, and has its own
  **Accepted** slice in the pie charts and an **Accepted** filter. Scans still find it; stored scans, scan
  reports and history graphs are not changed, and the per-system Critical and High figures in the server tables are
  counted when the scan runs. A new image tag, or a host added again under the same name, starts without
  exceptions; removing a Linux or Windows target deletes its exceptions.

## 0.6.1 (2026-12-10)

Kubernetes compliance, Alpine Linux hosts, and a new look.

### New

- **Kubernetes compliance.** The cluster is checked against the CIS Kubernetes Benchmark (1.23) using Trivy
  Operator's configuration audit and RBAC reports, with scores, history, schedules and exceptions like the other
  platforms. A control passes only when something was checked and nothing failed; manual controls and node checks
  (which find nothing to inspect on k3s) show as not checked and are left out of the score. Needs Trivy Operator with
  `configAuditScannerEnabled`, `rbacAssessmentScannerEnabled` and `reportRecordFailedChecksOnly: "false"`. The chart
  adds read access to those reports and to nodes.
- **Alpine Linux** targets (for example Kubernetes nodes) are scanned with the Linux platform, over the same SSH
  account and key. The scan prints the release and `apk list --installed`; Securitas compares every installed
  package (by source package) with **Alpine's security database (secdb)** for the host's release and lists the CVEs
  fixed in newer versions, with the fix (`apk upgrade: <package>>=<version>`).
- **Severity from the NVD** for the Alpine findings (secdb has none): one lookup per CVE, cached for 30 days (unrated
  CVEs re-checked daily). Lookups are rate-limited and stop after `config.nvdBudget` seconds per scan (default 600);
  later scans rate the rest. An optional NVD API key (`config.nvdApiKeySecret`) raises the limit tenfold.
- **End of support:** a host on an Alpine release past its end of support (from Alpine's release list) shows
  "(out of support since <date>)" with its OS and a warning on the report.
- **Vulnerabilities → Sources** lists Alpine secdb and the NVD (they follow the Linux switch), and *How Linux is
  scanned* explains the Alpine part.
- **CVEs over time** (Home and *Vulnerabilities → Summary*) shows **Critical and High** by default; checkboxes add
  Medium, Low and Unknown (*Show*). The choice is kept when switching between daily, weekly and monthly.
- **One page per platform:** *Vulnerabilities → Report* is now an overview (the summary table and *Export all to
  PDF*); each platform has its own page, `/report/<platform>` (Kubernetes, Linux, Windows), with its servers, CVEs,
  filters and its own PDF export (`/report/<platform>.pdf`). Links from Home, the Summary and the pie charts open the
  platform's page. A scan's report (Scans → #n) still shows every platform on one page.
- **OS filters** on the Linux and Windows pages: **OS** (e.g. Rocky Linux, Alpine Linux, Windows Server) and **OS
  version** (major version, e.g. Rocky Linux 9, Windows Server 2022; Alpine by release branch, e.g. Alpine Linux
  3.21), built from the servers in the report. Filtering keeps only those servers in the server table and only the
  CVEs on them, each listing only those servers; the PDF export follows the filter.

### Changed

- **New look.** A left sidebar with icons replaces the top menu, every page has the same header and tabs, and cards,
  tables, buttons, form fields and status badges share one style in light and dark. The dashboard figures are icon
  tiles, and the sign-in page is redesigned. Icons are inline SVG: still no scripts or outside requests. PDF exports
  keep their layout.
- The Linux scan script is plain POSIX `sh` (run with `sh -c` instead of `bash -c`), so hosts without bash work.
- Helm values: `config.alpineSecdbUrl`, `config.alpineReleasesUrl`, `config.nvdUrl`, `config.nvdBudget`,
  `config.nvdApiKeySecret`.

### Fixed

- **Removing a target only changes what comes after.** Before, a removed host's last compliance score stayed in the
  *compliance over time* averages for good. It now drops out from the day it is removed; earlier points, past reports
  and stored results keep it. (0.6.1-rc.4 and rc.5 deleted that history; this version no longer does.)
- Removing a target also deletes its **server exceptions**, so a host added again under the same name does not
  inherit them. Baseline exceptions are kept.

### Notes

- Alpine's security database records few kernel CVEs; the kernel is effectively not covered.
- Version comparison follows apk-tools and was checked against `apk version -t` on Alpine 3.21.

## 0.6.0 (2026-11-24)

Compliance you can tailor and trust: exceptions for failed rules, a Linux agent that runs the same checks on every
host, benchmark packages built from the official CIS documents, and a compliance report by test.

### New

- **Exceptions on failed rules.** On a host's compliance result, each failed rule has a drop-down
  (*BASELINE EXCEPTION* or *SERVER EXCEPTION*) and a reason (required). A **baseline exception** applies to every
  host checked against that benchmark (matched by benchmark name, e.g. `RHEL9-CIS`, so it carries over to a newer
  version of the same role); a **server exception** applies only to that host and wins over a baseline one.
  Choosing *No exception* removes the exception that applies. Admins only; viewers and operators can read them.
- **Accepted results.** Compliance scans after an exception is saved report the rule as **Accepted** (yellow),
  with the exception type and reason next to it. Until the next scan, the rule stays Failed and shows
  *Exception saved*. Removing an exception makes the rule Failed again from the next scan.
- **Score.** Accepted rules count as met: score = (passed + accepted) / (passed + accepted + failed).
- **Compliance → Exceptions**: every exception with its benchmark, rule, scope, host, reason, who saved it and
  when; admins can remove them there. Every change is in the audit log.
- **Settings → Certificates** (admins only): see the web site's TLS certificate (names, issuer, validity, days
  left, fingerprint) and replace it with PEM files (certificate, key, optional chain; or pasted text) or a
  PFX / PKCS#12 file with its password. *Check* shows the new certificate and any problems; *Replace* (with
  Confirm) writes it to the ingress TLS Secret, which the ingress picks up by itself. Refused when the key does not
  match, the certificate is expired or not yet valid, lacks server authentication, or does not cover the ingress
  host names; warns when it expires within 30 days, is self-signed or comes without its issuing CA. Securitas
  keeps no copy of the key; every replacement is in the audit log. Chart: `ingress.manageCertificates` (default
  `true`) adds a Role that can only get and patch the Secrets named in `ingress.tls`.
- **Friendlier schedules** on *Vulnerabilities → Schedules* and *Compliance → Schedules*: pick every hour (at
  minute), every day, chosen weekdays or a day of the month, and a time, in the configured time zone; each
  platform shows its schedule in words ("Every Monday and Thursday at 05:00 EST") and the next three runs.
  *Advanced (cron)* keeps a raw cron field. Schedules are still stored and run as cron; existing ones open in the
  matching picker.
- **The built-in admin account** (`SECURITAS_ADMIN_USERNAME`) has no role drop-down and cannot be disabled: it
  always stays an Admin, so no other admin can take its rights away.
- *Compliance* menu: **Exceptions** now comes before Schedules.
- The **compliance score per host** bars moved from Home to *Compliance → Summary*.
- **Securitas agent for Linux** (RPM `securitas-agent`, Rocky/RHEL/AlmaLinux 8 and 9, x86_64): the compliance
  wrapper, a checksum-pinned Goss and `securitas-agent-setup` (scan account, Securitas's SSH key with
  `restrict`/`from=`, one sudo rule for the wrapper). Install with one line from Securitas
  (`curl -fsS https://<securitas>/agent/install.sh | sudo bash`) or from the RPM on each GitHub release.
  **Settings → Agent** (admins) shows the install command and the allowed source addresses.
- **Audit content copied at scan time:** upload the benchmark's Ansible-Lockdown audit zip on its page; each
  Linux compliance scan builds one bundle from it (with the settings below), copies it to a random hidden file in
  `/tmp`, and the agent runs it as root in a new root-only directory and deletes it. Every host runs the same
  content; each result shows the bundle's fingerprint ("host copy" when a host's own copy was used).
- **Securitas benchmark packages** built from the official CIS benchmark PDF (`tools/cis_package.py`, needs
  pypdf): every recommendation's ID, title, **Automated/Manual label** and profiles exactly as the document states
  them (only these facts, no prose; the PDF's SHA-256 is recorded), plus the audit checks in `audit/`. The build
  stops when the checks name rules the document does not have, and reports Automated recommendations without a
  check. Upload a package like a role zip; its checks are stored as the benchmark's audit content.
- Every rule title (host and target results, benchmark rules, exceptions) ends in **(automated)** or
  **(manual)**, the official CIS label from the package. Ansible-Lockdown role zips carry no such label (their
  PATCH/AUDIT means "the role fixes it" / "audit only", which differs from CIS for 28 RHEL 9 rules), so the
  benchmark page shows it separately as "role: fixes it / audit only".
- **Compliance → Exceptions**: filter by BASELINE or SERVER exceptions.
- **Compliance → Report** has two tabs: **Compliance Report by Target** (the report as before) and **Compliance
  Report by Test**: every rule of each active benchmark with how many targets passed, were accepted, failed, did
  not apply or had no automated check (search, checked rules only, rules that failed somewhere). Each rule number
  opens that test on every target: its result, exception and the failed tests' output.
- **Every automated check runs:** where the audit content includes check folders for only one choice
  (firewalld or nftables, journald or rsyslog), the bundle runs both; the alternative a host does not use fails
  and can be accepted with an exception.
- **Audit settings** per benchmark (e.g. `rhel9cis_nfs_server`): from the audit content, then the role zip (on/off
  and number settings only; the role's text values can be Ansible expressions), then what an admin sets on the
  benchmark page. Rules that the audit skipped for such a setting (2.1.9 and 2.1.12
  on RHEL 9 by default) get real checks once it is off.
- **Home** has two tabs, **Vulnerabilities** (the default) and **Compliance**, each with its own headline
  numbers, table and charts.
- **Compliance → Schedules** shows only the picker (no cron field or Advanced option; cron is still used behind
  the scenes). Compliance → Summary shows each schedule in words.
- **Compliance → Report**: the Linux and Windows tables have the same column widths, so they line up; each
  system links to its new **compliance page** (`/compliance/targets/<id>`): benchmark, newest check, every check
  with its score, and the newest check's rules with the exception drop-downs.
- *Active benchmarks* removed from *Compliance → Summary* and *Report* (the same information, with the rules
  checked, is on *Compliance → Benchmarks*). *Benchmarks* now lists Kubernetes too (Trivy `k8s-cis`, not set up
  yet) with the same columns as Linux and Windows.
- **Compliance over time** graph on Home and Compliance → Summary: the average compliance score per platform
  (each host's newest check at the end of each day, week or month), daily, weekly or monthly like the CVE graph.
- The *over time* graphs (CVEs and compliance) now open on the **daily** view (was weekly).
- **Charts and tables** have an Accepted colour and column: the per-host score bars, the rule-result pies, Home,
  Compliance summary, report, scan list and scan pages.

## 0.5.0 (2026-11-21)

Compliance: a library of CIS benchmarks, and Linux and Windows hosts checked against them.

### New

- **Compliance → Benchmarks.** Upload an [Ansible-Lockdown](https://github.com/ansible-lockdown) CIS role as the
  zip GitHub offers on its release page (for example `RHEL9-CIS-2.4.2.zip`, one folder `<role>-<version>`).
  Securitas reads it without running anything and stores:
  - the benchmark under its role name and version (`RHEL9-CIS-2.4.2`), shown as
    `RHEL9-CIS 2.4.2 · uploaded 2026-11-20`, with who uploaded it, the file name, size and SHA-256;
  - the CIS document version (`v2.0.0`), the operating system it is for (RHEL 9 family) and the role's metadata;
  - every rule: ID, title, automated (PATCH) or manual (AUDIT), profile level tags, NIST 800-53 mappings, the
    role's on/off variable and its default;
  - the original zip, which admins can download again.
- **Several versions side by side.** Loading the same role/version twice is refused; a different version is
  added next to the old one. One benchmark per operating system is *active* (the first one loaded becomes it);
  admins can switch.
- **Which rules are checked.** Each benchmark has a profile: Level 1 or Level 2, Server or Workstation (Level 1
  Server by default; Level 2 includes Level 1). Single rules can be switched on or off; those choices are marked
  *Set here* and can be cleared. The rule list can be searched and filtered by section, level, type and state.
- **Remove a benchmark** from the benchmark list (tick *Confirm*, then *Remove*, as on the Targets page) or from
  its own page: its rules, choices and stored zip go with it.
- Viewers and operators can browse benchmarks and rules; only admins change them. Every upload, change,
  download and removal is in the audit log.
- Linux and Windows CIS roles are read (Windows roles such as `Windows-2022-CIS`, with member-server and
  domain-controller levels); STIG roles are refused for now. Kubernetes compliance will come from Trivy Operator's CIS report, so it needs no upload.

- Chart text is a little smaller, and the compliance score bars are thinner (charts are drawn at the page width).
- **Home page** (`/`): vulnerabilities and compliance at a glance: headline numbers (priority CVEs, known
  exploited, critical, systems, compliance score, systems checked, rules failed), both platform tables, the CVE
  history graph and severity pies, a compliance score bar per host (passed and failed rules, lowest score
  first) and a pie of rule results per platform.
- **About page** (top menu): version, what is scanned and how, data sources, database, time zone, your
  account, source code and licence.
- **Scan only some hosts.** On *Compliance → Scans*, tick one or more hosts to check just those; leave them all
  unticked to check every matched host of the platforms ticked. The scan history and the scan page show the
  selection.
- **Linux compliance checks.** *Compliance → Scans → Run compliance scan* checks each enabled Linux target
  against the active benchmark for its OS (matched by the OS its latest vulnerability scan saw) with
  [Goss](https://github.com/goss-org/goss) and the benchmark's Ansible-Lockdown audit content (for
  `RHEL9-CIS-2.4.2`: `RHEL9-CIS-Audit`, branch `benchmark_v2.0.0`). Over SSH, as the scan account, Securitas runs
  `sudo -n /usr/local/sbin/securitas-cis-audit <benchmark> server|workstation`. Ansible installs that wrapper,
  Goss and the audit content root-owned on each host, with a sudo rule for the wrapper only, so the scan account
  cannot change what runs as root. Goss changes nothing on the host.
  - Every rule the benchmark checks (its profile and the rules switched on or off) gets a result: *Passed*,
    *Failed*, *Not applicable* (all its tests skipped) or *No automated check* (manual review). A rule fails when
    any of its tests fails; the audit content's "Manual Check Required" placeholders do not count.
  - The score is passed / (passed + failed).
  - Each scan has a page with every host's counts and score, its log, and per host every rule with its tests
    (failed first, with Goss's message), filterable by result.
  - Results keep the benchmark's name, version, profile and rule titles, so they stay readable after the
    benchmark is removed.
  - Compliance schedules now start Linux compliance scans. Compliance scans have their own worker, so they
    run alongside vulnerability scans.
- **Windows compliance checks.** Windows Server hosts are checked against the active Windows benchmark for
  their OS (for example `Windows-2022-CIS-4.2.0`, `Windows-2025-CIS-1.2.2`) with
  [syver](https://github.com/krameff/syver), the Goss fork the Ansible-Lockdown Windows audits are written for, and
  the benchmark's audit content (`Windows-2022-CIS-Audit` branch `benchmark_v4.0.0`, `Windows-2025-CIS-Audit`
  branch `benchmark_v1.0.0`). Over WinRM, as the scan account, Securitas starts the scheduled task
  `\Securitas\CIS Audit <benchmark>`, which runs the audit as SYSTEM, waits for it and reads its JSON result from
  `C:\ProgramData\Securitas\CIS`. Ansible installs syver (pinned, checksum- and signature-checked), the content,
  the wrapper and the task. The scan account may only start the task and read its output, so it cannot change
  what runs as SYSTEM.
  - Windows benchmarks tag rules for **member servers** or **domain controllers**. The default Windows profile
    is *Level 1, by each host's role*: a domain controller gets the domain controller rules, a member server
    the member server rules (the role is read from the host when it is checked). Fixed member-server and
    domain-controller profiles, and Level 2, can be chosen per benchmark.
  - The CIS *Next Generation Windows Security* rules (tagged `ngws-*`) are in neither Level 1 nor Level 2.
    They can be switched on one by one.
  - Each result records the role the host was checked as.
  - The task is started and watched through the Task Scheduler COM API, which honours the task's own permissions.
    `Get-ScheduledTask` reads a WMI namespace that a non-admin scan account cannot read.
- **Compliance summary.** *Compliance → Summary* (`/compliance`) has one row per platform: systems, how many
  are matched to an active benchmark, which benchmark, the check results (empty until a checker exists) and the
  schedule, plus the active benchmarks.
- **Compliance schedules.** *Compliance → Schedules* sets a cron schedule per platform for compliance scans,
  stored apart from the vulnerability scan schedules. They are saved but start nothing until a checker exists.
- **Compliance report.** *Compliance → Report* (`/compliance/report`) lists the active benchmark per operating
  system and every enabled target with its OS, its benchmark and its newest check (passed, failed, score).
  Kubernetes has no checker yet.

### Changed

- **New menus.** The top menu is *Home*, *Vulnerabilities*, *Compliance*, *Targets*, *Audit log*, *Settings* and
  *About*. The vulnerability summary moved from `/` to `/vulnerabilities`; `/` is now the Home page.
  - *Vulnerabilities*: Summary, Report, Scans, **Schedules** (moved from Settings to `/vulnerabilities/schedules`;
    they are vulnerability scan schedules) and **Sources** (moved to `/vulnerabilities/sources`).
  - *Compliance*: Summary, Report, Scans, Schedules and Benchmarks.
  - **Targets** (`/targets`) and **Audit log** (`/audit`) moved out of Settings to the top menu (admins only).
  - The menu bar's subtitle reads *Vulnerabilities and Compliance*; the cluster name moved to the About page.
  - Settings keeps Users, Authentication and Scan credentials. Users whose role has no settings pages
    (viewers, operators) no longer see the Settings menu.
  - The vulnerability Report and Scans addresses (`/report`, `/scans`) are unchanged. The old addresses
    (`/settings/sources`, `/settings/schedules`, `/settings/targets`, `/settings/audit`, `/settings/compliance`)
    redirect to the new ones.

- **Target setup guide.** [docs/target-setup.md](docs/target-setup.md) explains how to prepare Linux and Windows
  hosts for vulnerability scans and compliance checks. [`contrib/`](contrib) has the wrapper scripts, the sudo rule,
  the scheduled-task installer and example Ansible playbooks.

### Upgrading from 0.4.0

- Six new tables (`benchmarks`, `benchmark_rules`, `benchmark_files`, `compliance_schedules`, `compliance_scans`,
  `compliance_results`) are created at startup.
- A column is added to `compliance_scans` (`hosts`) at startup if a 0.5.0 release candidate created the table
  without it.
- Windows compliance checks need syver, the audit content, the wrapper and the scheduled task on each host:
  uhlix-net/ansible `Windows_Securitas_CIS_Audit.yml`; the interface is described in `securitas/scan_compliance.py`.
- Linux compliance checks need Goss, the audit content, the wrapper and its sudo rule on each host. uhlix-net/ansible
  `Linux_Securitas_CIS_Audit.yml` installs them; the wrapper's interface is described in `securitas/scan_compliance.py`. No change to
  existing data.
- New dependency: PyYAML.
- Uploads are up to 25 MB; if an ingress in front of Securitas limits request bodies, allow at least that.

## 0.4.0 (2026-11-19)

The report shows every CVE, not only priority ones, and the Summary page shows how the counts change.

### New

- **CVEs over time.** The Summary page has a graph of distinct CVEs per platform, one shaded line each, under
  the summary table. Choose daily (last 7 days), weekly (last 3 months, the default) or monthly (last year).
  Each point is the newest successful scan at the end of that day, week or month. Hover a point for its
  value; *Show as a table* lists the numbers.
- **CVEs by severity.** Under the graph, a pie chart per platform of its CVEs at every severity level, with
  counts and percentages.
- **Severity filter on the report.** Tick one or more levels (Critical, High / Important, Medium / Moderate,
  Low, Unknown) and optionally *Priority CVEs only*. Works on the current report, past scans and Export to PDF.
  Long CVE tables are split into pages of 200 on the web page. The PDF lists the first 500 matching CVEs per
  platform in ranking order and says how many it left out (a PDF of every CVE would not fit the pod's memory).

### Changed

- **Every CVE is listed.** The report used to list only priority CVEs (CISA KEV or EPSS at or above the
  threshold). It now lists all of them, priority CVEs first and tagged *priority*. *Priority CVEs only* brings
  back the old view. The summary table's counts are still priority CVEs.
- The page needs no script: charts are drawn on the server as SVG, so the Content-Security-Policy is unchanged.

### Upgrading from 0.3.0

- A new table, `result_stats`, is created at startup and filled from the scans already stored, so the graph
  has history straight away (up to the retention period). This runs once and takes a moment per stored scan.
- Scans saved from 0.4.0 on store every CVE in their report, so the database grows faster than before.
  Past scans saved by earlier versions still show only their priority CVEs.
- PDFs are now made one at a time, since each can use a few hundred MB. Keep the memory limit at 1 GiB or more.

## 0.3.0 (2026-11-19)

Administration moves into the browser, and Securitas explains where its data comes from.

### New

- **Settings menu.** One place for everything administrative: Users, Authentication, Scan credentials,
  Targets, Schedules, Sources and the Audit log. Each user sees the pages their role allows (viewers see
  Sources). The old addresses (`/admin/...`, `/schedules`) redirect.
- **LDAP and single sign-on configured in the browser.** Server, bind account and password, search bases,
  nested groups and StartTLS for LDAP; issuer, client ID and secret, scopes, claims and button label for
  OpenID Connect; an on/off switch for each, and a *Test the provider* button for SSO. Changes apply to the
  next sign-in, without a restart.
- **Scan credentials in the browser.** The Linux SSH user, port and private key, and the Windows WinRM
  account, password, port, HTTPS and authentication method, with a *Test a connection* button that signs in
  to a chosen target and reports who it signed in as (recorded in the audit log).
- **Secrets are encrypted and write-only.** Passwords, the SSH key and the OIDC client secret saved in the
  browser are encrypted in the database with a key the chart generates (`settings.secretKey`). They are never
  shown again; they can only be replaced or put back to the deployment's value. Every change is in the audit
  log, without secret values.
- **Sources page.** Describes each data source (CISA KEV, FIRST EPSS, Trivy Operator, dnf security advisories,
  Microsoft MSRC release data): what it is, how Securitas uses it, how often it updates, where it comes from,
  when it was last fetched or scanned, and what turning it off changes. It also explains how each platform is
  scanned and shows the exact shell and PowerShell scripts the scanners run on a host.
- **Sources can be turned off.** KEV and EPSS each have a switch (with both off, every CVE is listed
  unranked), and the EPSS threshold can be changed. Turning off Trivy, dnf or MSRC turns off scanning of that
  platform: scheduled and manual scans skip it, and its last results stay in the report marked as no longer updated.
- **Summary at the top of the report.** The Summary page's table (status, last scan, systems, priority CVEs,
  known exploited, critical, high, totals) now opens the report, past scans and the PDF.

### Changed

- **Settings and Helm values.** A value saved on a Settings page overrides the Helm value; anything not saved
  there still comes from Helm. Every field shows which applies.
- **Top menu.** Now Summary, Report, Scans and Settings.

### Upgrading from 0.2.0

- `helm upgrade` adds the Secret `<release>-key` (the encryption key). Back it up with the database: without
  it, secrets saved in the browser cannot be read (Securitas then falls back to the Helm values and says so on
  the Settings page). To bring your own key, set `settings.secretKey.existingSecret`.
- Nothing else changes until you save something on a Settings page.

## 0.2.0 (2026-11-19)

Securitas grows from a single Kubernetes report page into a scanner for Kubernetes, Linux and Windows,
with scheduled and on-demand scans, history, sign-in and roles.

### New

- **Linux scans (RHEL family).** Connects over SSH with a key and lists pending security advisories
  with `dnf updateinfo`. It can compare against upstream repositories instead of the host's own
  (for hosts on Foreman/Katello or Satellite content that lags). The SSH host key is recorded on the
  first scan and checked on later scans.
- **Windows scans.** Connects over WinRM (HTTPS by default) and compares the OS build and update revision
  with the fixed build of every CVE in Microsoft's monthly security release data. Needs no admin
  rights: Remote Management Users plus WMI *Enable Account* and *Remote Enable* on `root\cimv2`.
- **Scheduled and on-demand scans.** Each platform has its own cron schedule, editable on the Schedules
  page. Operators and admins can start a scan at any time.
- **Scan history.** Every scan is kept with its log, and can be opened and exported to PDF as it was at the time.
  You can filter the history by platform: the status and counts shown are that platform's, and scan
  links open its section.
- **Summary page.** The page you land on after sign-in. It lists each platform with its scan status, last scan,
  systems, priority CVEs, known exploited, critical and high counts. Each platform name links to its
  section of the full report, which moved to `/report`.
- **Failed scans are flagged, not hidden.** A failed or partial platform scan is shown, with its error, in the
  summary, the report and the PDF. If the newest scan failed, older results stay visible but are marked as older.
- **Sign-in.** Local accounts, LDAP / Active Directory (with nested groups) and OpenID Connect
  single sign-on (authorization code flow with PKCE). Local sign-in can be turned off; a break-glass
  admin is created at install.
- **Roles.** Viewer, Operator and Admin, with group-to-role mappings for LDAP and SSO users.
- **Admin pages.** Scan targets, users, authentication settings and group mappings, and an audit log of every
  sign-in, scan and change.
- **Light and dark mode**, chosen per user.
- **PostgreSQL** for users, schedules and history. The chart bundles a PostgreSQL StatefulSet, or it can use
  an external server.

### Changed

- Every page now requires sign-in.
- The report moved from `/` to `/report`; `/` is the summary.
- Kubernetes reports are no longer refreshed on a timer. They are scanned on the `kubernetes` schedule
  (default hourly at :05) or on demand.
- The web UI uses 85% of the window width.

### Upgrading from 0.1.0

- `helm upgrade` works. The chart now also creates a PostgreSQL StatefulSet with a 2 Gi volume, so the cluster
  needs a default StorageClass, or set `database.bundled.storage.storageClass`, or point
  `database.external.*` at your own server.
- `config.refreshSeconds` and `replicaCount` were removed: use `scanning.schedules.kubernetes`. The chart
  always runs one replica, because the scheduler and scan worker run in the web process.
- After the upgrade, sign in as `admin` with the password from the `securitas-admin` Secret.
- `extraPlatforms` still works as before.

## 0.1.0 (2026-11-17)

First release: a read-only CVE report for Kubernetes clusters scanned by Trivy Operator. Findings are ranked
with the CISA KEV catalog and EPSS scores and shown on one web page, with PDF export.
