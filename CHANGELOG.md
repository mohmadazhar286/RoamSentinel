# Changelog

All notable changes are recorded here. The project does not yet publish signed
versioned releases; entries describe the current development baseline.

## Unreleased

### Fixed

- RoamSentinel no longer reports its own encoded PowerShell checks as an attack. Only the exact process and command it started
  are excepted; the same command from any other process is still critical
- A program is no longer taken for an AI agent because its command line mentions one, such as Java building in a folder named
  after an agent. Command lines still count for programs that run scripts (Node, Python, VS Code, Bun, Deno, uv)
- The service comes back by itself when Windows gives up on its start after a restart of the PC: a scheduled task starts it
  within 10 minutes. Windows' own recovery settings only cover a crash

### Added

- RS Console UI expansion with dynamic CodeGate active rules table, agent egress network isolation controls and active firewall rules table, and Model Context Protocol (MCP) tool call audit posture counters and real-time event feed
- Model Context Protocol (MCP) Tool Call Auditing and Policy Engine with dedicated SQLite telemetry persistence (`mcp_tool_events`), detection rule `RS-AGENT-MCP-001` (MITRE `T1059.001`, `T1562.001`, `T1552`), and `/api/v1/agents/mcp-events` and `/api/v1/agents/mcp-summary` endpoints
- Dynamic RS CodeGate Execution Engine compiling and activating imported bundle regex rules in database-backed `codegate_active_rules`, executing active rules in offline code scanning, Git pre-receive validation, and exposing `/api/v1/codegate/rules`
- AI-Agent Governance expansion adding catalog support for Claude Code,
  Google Antigravity, Continue, Goose, and Model Context Protocol (MCP) servers
- Detection rule `RS-AGENT-CHILD-001` detecting when governed AI agents spawn
  suspicious child processes (encoded shell commands, downloader execution,
  or defense impairment) with MITRE ATT&CK `T1059.001`, `T1204.002`, and `T1105` mappings
- Reversible Agent Egress Network Controls with bidirectional Windows Firewall
  isolation, dedicated `agent_egress_rules` SQLite persistence, audit logging,
  and `/api/v1/agents/egress-rules` endpoint visibility
- Module experience manifest endpoint and contract-driven RS Console workspace
  shell for future module-wise UI isolation without changing existing
  `/api/modules` compatibility
- Protection Scheduler module registration, module-owned scheduler experience
  endpoint, and shared-console scheduler health surface
- Scheduler status CLI export and inclusion of scheduler health in periodic
  offline evidence bundles
- Initial Version 1 Device Integrity inventory and `/api/v1/device-integrity`
  endpoint for drivers, installed software, registry persistence, monitored
  files, and PowerShell security posture
- Expanded Device Integrity baselines for local services, scheduled tasks,
  firewall profiles, and network listeners
- Device Integrity findings projected from baseline events with reviewable
  status updates and audit records
- Offline RS CodeGate path-scan foundation with persisted submissions,
  findings, verdicts, content hashes, redacted evidence, CLI support, and API
  access
- Git push traceability foundation with persisted repository, branch/ref,
  revision, changed-file, verdict, and audit records plus Windows VM hook
  templates
- Offline CodeGate bundle import foundation with SHA-256 validation, supported
  bundle types, freshness display, CLI/API access, and audit records
- Analyst-authenticated CodeGate CSV exports and shared-console filters for
  submissions, Git push audits, and offline bundle freshness
- Analyst-authenticated CodeGate drilldown endpoints and shared-console detail
  panel for submission findings, Git push revisions, actors, and changed files
- CodeGate Git hook installer script with per-repository policy file support
  for offline VM repositories
- CodeGate Git hook policy review script for offline validation and JSON
  reporting across repositories
- CodeGate Git hook policy approval script with local approval metadata and
  append-only approval history in each repository policy file
- Profile-aware publish and install validation for `Workstation`, `AgentOnly`,
  and CodeGate-enabled VM packages with `install-profile.json`
- CLI backup export plus periodic local evidence export script with SHA-256
  manifest, CodeGate hook policy review capture, and age-based retention
- MobileBridge local enrollment and heartbeat helper scripts, plus offline RS
  Console QR pairing payloads and command instructions that consume generated
  pairing codes without exposing the loopback-only service
- Minimal personal-device protection profile API and staging deployment gate
  script for Sophos-like local blocking of risky deployment artifacts before
  promotion
- Offline VM release rehearsal script and final freeze checklist for the
  CodeGate-enabled university VM pilot
- Offline university VM deployment profile with readiness script, publish
  validation for CodeGate hook assets, and deployment runbook
- Shared-console Device Integrity workspace
- Agent-hosted periodic Device Integrity monitor, SQLite baselines, and
  explainable added/changed/removed event history
- RSAS v1.0, the formal system architecture specification and implementation
  contract for future platform work
- Broadened scope document for offline university VM operation, RS CodeGate
  intake auditing, future RS Control, and RS Insider staging
- Shared light/dark theme tokens with system preference and manual selection
- Visible Browser Console, Desktop Console, and Service Agent mode indicators
- Device Shield, RS CodeGate, and RS Insider module registrations and contracts
- Theme contrast, RS Console route-parity, and module-registration tests
- RS logo placeholder in the shared console header

### Changed

- Dashboard adopts the devhub shared design base 2.2.0 under the Sentinel
  tokens: vendored `public/css/shared/` (roles, accessibility, motion, print,
  self-hosted DM Sans), teal `#0b6577` / `#5cc8d7` as the only interactive
  colour, flat panels without gradients, grid overlay or drop shadows, 4/8/12 px
  corners, DM Sans at 300–500, sentence-case labels and one uppercase eyebrow
  style, no emoji in the workspace selector, and a distinct style for
  `critical` (it shared the `high` style before)
- In-page confirmation dialog replaces the browser `confirm()` and `prompt()`
  for response, firewall, agent, backup, purge, pairing and sync actions;
  cancelling the review-note dialog now cancels the alert disposition
- "RS" monogram icon, `theme-color` and web manifest; the page title is
  "RoamSentinel" on Protect and "Workspace · RoamSentinel" elsewhere
- Theme toggle, tabs, filters and inputs are at least 44 px tall; row buttons
  keep a 32 px look with a 44 px hit area
- RS Console now hosts the complete public dashboard instead of a reduced UI
- Browser Console and RS Console now use identical API endpoints and features
- Project, package, and UI identity now use RoamSentinel and RS component names

### Removed

- Reduced console-only dashboard implementation
- Previous product identity and dual-brand metadata

## 0.20.0-preview - 2026-07-06

### Added

- Windows Service hosting with automatic service recovery installation scripts
- `%ProgramData%\RoamSentinel` data, logs, and configuration separation
- Runtime path service and DPAPI machine-scoped local secret store
- SHA-256 and SQLite-integrity-validated backup restore API and CLI
- ASP.NET test-host endpoint contracts and response dry-run coverage
- Publish-output validation and service install/uninstall scripts
- Native WPF management console and combined workstation/server-VM installer
  profile, with an optional headless agent-only profile

### Changed

- Product and assembly version advanced to `0.20.0-preview`
- Relative database and logging paths now resolve inside their dedicated
  ProgramData directories

### Added

- Consolidated installation, architecture, security, administration, testing,
  roadmap, and project documentation
- Windows/XAMPP workspace instructions with Kestrel hosting clarification
- Product and assembly version `0.15.0-preview` (previous baseline)
- RoamSentinel branding metadata
- Administrator-only ZIP backup export with SQLite snapshot, manifest, restore
  instructions, audit record, and dashboard control
- Commercial license placeholder and installer-readiness assessment
- Explicit roadmap for Sysmon, Sigma, YARA, memory forensics, Cloud/XDR, and AI
  Security Copilot

### Removed

- Superseded monolithic entry point and duplicate `wwwroot` dashboard assets;
  the active composition root is `app\Program.cs` and static root is `public`

## 2026-07-05 - Security Platform Foundation

### Added

- Modular application boundaries for telemetry, detection, response, threat
  intelligence, AI-agent governance, dashboard, database, configuration, and
  logs
- SQLite migrations and repositories for telemetry, events, rules, ATT&CK,
  indicators, agents, response evidence, settings, and audit records
- Process, network, startup, scheduled-task, service, Defender, Firewall,
  resource, agent, suspicious-path, and process-lineage telemetry
- Weighted rule engine with five severity levels and ATT&CK mappings
- Local IOC management and adapters for VirusTotal, AbuseIPDB, AlienVault OTX,
  and MISP
- Controlled Defender, Firewall, process, file, startup, and alert response
  actions
- Known AI-agent catalog, trust states, network observations, risk scoring, and
  shared-host safeguards
- Ten-section operational dashboard and compatibility read endpoints
- Structured application, security, response, and error logs
- Local sessions, Viewer/Analyst/Administrator roles, CSRF protection, input
  validation, security headers, elevation checks, and safe process execution
- Automated coverage for detection rules, risk boundaries, MITRE mappings,
  threat providers, agent registry, response logging, database constraints,
  security hardening, configuration, and telemetry

### Changed

- Product identity standardized as RoamSentinel
- Static UI moved from `wwwroot` to `public`
- Legacy JSON state is imported once into SQLite and retained as backup
- Defender scans launch asynchronously so full scans do not block the dashboard
- Scheduled-task enumeration tolerates Windows-protected directories
- Empty AI-agent observation cycles now mark previously running agents stopped

### Security

- Dashboard binding is validated as loopback-only
- Write actions fail closed without configured authentication
- Response attempts retain actor, result, error, and before/after evidence
- Secrets are externalized to environment configuration
