# Software Requirements Specification — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Software Requirements Specification · pack item 1 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
RoamSentinel (RS) is a local-first Windows endpoint-security and AI-agent-governance application. One ASP.NET Core process (hosted as the Windows Service `RoamSentinel`) collects host telemetry through PowerShell and .NET APIs, evaluates database-backed detection rules, maps findings to MITRE ATT&CK, enriches indicators, offers controlled response actions, and stores everything in SQLite. A browser dashboard and a thin WPF/WebView2 shell ("RS Console") use the same loopback HTTP API. Additional modules cover Device Integrity baselines, RS CodeGate (offline code-intake scanning and Git push traceability), MobileBridge (companion-device ingestion), AI-agent and MCP governance, app-activity review, malware posture, and a protection scheduler.

Stack: C# / .NET 10 (`net10.0-windows`), ASP.NET Core minimal APIs on Kestrel, SQLite via Microsoft.Data.Sqlite, vanilla JavaScript dashboard (`public/`), WPF + WebView2 shell (`Console/`), PowerShell scripts for build, install and operations, xUnit tests (`RoamSentinel.csproj:1-47`, `Console/RoamSentinel.Console.csproj`, `tests/RoamSentinel.Tests/RoamSentinel.Tests.csproj`).

In scope: the single-host Windows agent, its loopback API, dashboard, CLI switches, scripts and tests in `apps/RoamSentinel`.
Out of scope (stated as non-goals in the ROADMAP (archived), "Non-Goals Until Re-Architected"): exposing the dashboard to a LAN or the internet, TLS decryption, claiming complete malware prevention, enterprise EDR coverage.

## 2. Users and roles
| Role | Who | Can do |
|---|---|---|
| Anonymous local caller | Any process that can reach `127.0.0.1:5117` | Call 60 of the 65 `GET /api/*` routes (read-only; the five CodeGate detail and CSV reads need Analyst), see rank "Viewer" (`app/Security/LocalSessionService.cs:105-109`; `tests/RoamSentinel.Tests/EndpointContractTests.cs:51-112`) |
| Viewer | Holder of `AccessControl:ViewerToken` | Same as anonymous plus a session; no write routes are reserved for Viewer except logout (`app/Api/AuthenticationEndpoints.cs:49-60`) |
| Analyst | Holder of `AccessControl:AnalystToken` | Viewer plus IOC enrichment and local IOC edits, alert disposition, CodeGate scans/details/CSV, MCP event recording, Device Integrity finding status (`app/Api/ThreatIntelEndpoints.cs:43,77,151`, `app/Api/ModuleEndpoints.cs:90,118,150,186,215,286`) |
| Administrator | Holder of `AccessControl:AdministratorToken` (or `Response:OperatorToken` fallback) | Analyst plus response actions, rule toggles, settings, purge, agent policy, backup export/restore, bundle import, mobile pairing, DevHub sync (`app/Security/LocalSessionService.cs:122-129`) |
| Mobile device | Companion client holding a device token issued at enrolment | Enrol, send heartbeat, app inventory and findings; no browser session (`app/Security/ApiSecurityMiddleware.cs:53-60`) |
| Local operator / Git hook | Person or script running `RoamSentinel.exe` with a CLI switch | Backup export/restore, CodeGate scan/git-push/bundle import, scheduler status export, with no token check (`app/Program.cs:192-371`) |

## 3. Functional requirements
Status is **Implemented**, **Partial** (what is missing is stated) or **Planned**. Simulated or mocked behaviour is Partial or Planned.

### 3.1 Authentication, sessions and access control (AUTH)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-AUTH-001 | A caller on a loopback address can exchange a configured token for a session whose role is Administrator, Analyst or Viewer; non-loopback login is refused and audited. | Implemented | `app/Security/LocalSessionService.cs:19-58,115-139` |
| FR-AUTH-002 | Login fails closed: an empty configured token never matches. | Implemented | `app/Security/LocalSessionService.cs:188-190` |
| FR-AUTH-003 | The Administrator token falls back to `Response:OperatorToken` when `AccessControl:AdministratorToken` is empty. | Implemented | `app/Security/LocalSessionService.cs:122-125` |
| FR-AUTH-004 | Sessions are random 256-bit identifiers held in memory, expire after `AccessControl:SessionMinutes` (default 30) and are delivered in an HttpOnly, SameSite=Strict cookie. | Implemented | `app/Security/LocalSessionService.cs:16,38-55,78-82`; `Config/PlatformOptions.cs:94` |
| FR-AUTH-005 | Every POST/PUT/PATCH/DELETE under `/api` except login and the four mobile ingest paths requires a valid session and the CSRF header `X-RoamSentinel-CSRF`. | Implemented | `app/Security/ApiSecurityMiddleware.cs:15-60` |
| FR-AUTH-006 | Roles are hierarchical (Viewer < Analyst < Administrator) and route handlers call `RequireRole` or `ResponseEndpointAuthorization.Require`. | Implemented | `app/Security/LocalSessionService.cs:105-109,177-183`; `app/Security/EndpointSecurity.cs:7-14` |
| FR-AUTH-007 | Login success/failure, logout and denied response actions are written to `audit_log`, `security.log` and `response_actions`. | Implemented | `app/Security/LocalSessionService.cs:87-103,141-168`; `app/Api/ResponseEndpointAuthorization.cs:20-34` |
| FR-AUTH-008 | 60 of the 65 `GET` routes do not check a session; the dashboard data, logs, audit log and DevHub summary are readable by any local caller. The five CodeGate detail and CSV `GET` routes require Analyst (role checks at `app/Api/ModuleEndpoints.cs:183,212,283,327,375`). | Implemented | `app/Api/LegacyReadEndpoints.cs:12-43`; `Dashboard/DashboardSectionEndpoints.cs:11-24`; `tests/RoamSentinel.Tests/EndpointContractTests.cs:51-112` (asserts 12 anonymous reads return 200) |
| FR-AUTH-009 | Per-account users, password rules, lockout and token rotation inside the app. | Planned | Not in code; tokens are static configuration (`Config/PlatformOptions.cs:89-97`) |

### 3.2 Configuration and runtime layout (CFG)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-CFG-001 | Startup is refused unless `RoamSentinel:BindUrl` is an absolute URL whose host is `127.0.0.1` or `localhost`. | Implemented | `Config/PlatformConfiguration.cs:37-42`; `app/Program.cs:44` |
| FR-CFG-002 | Typed option sections are bound and validated at startup (positive intervals, ordered severity thresholds, token length 16-512 when set, provider URLs absolute). | Implemented | `Config/PlatformConfiguration.cs:5-33,44-255` |
| FR-CFG-003 | Mutable state lives under `%ProgramData%\RoamSentinel\{data,logs,config}` (root overridable by `ROAMSENTINEL_PROGRAMDATA`); an optional `config\appsettings.json` is layered on top of the shipped one. | Implemented | `Core/RuntimePathService.cs:12,14-42`; `app/Program.cs:36-42` |
| FR-CFG-004 | Any option can be overridden by ASP.NET Core environment variables with `__` separators (names listed in `.env.example`). | Implemented | `app/Program.cs:26-30`; `.env.example` |
| FR-CFG-005 | Local secrets are stored with DPAPI (`LocalMachine`) in `config\<name>.secret`. | Partial | `Core/DpapiSecretStore.cs:7-66` exists and is registered at `app/Program.cs:75`, but no code reads or writes a secret through `ILocalSecretStore`; tokens and API keys still come from configuration |

### 3.3 Telemetry (TEL)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-TEL-001 | Collect TCP connections and UDP endpoints with process attribution. | Implemented | `Telemetry/WindowsTelemetryService.cs:16-30` |
| FR-TEL-002 | Collect running processes with memory, CPU, handles, threads, parent PID/name and command line. | Implemented | `Telemetry/WindowsTelemetryService.cs:32-55`; `Telemetry/ProcessTelemetryCollector.cs`; `app/SecuritySnapshotService.cs:66-90` |
| FR-TEL-003 | Collect startup entries (Run keys, startup folders), scheduled tasks and Windows services, and project auto-start services and tasks into the startup input. | Implemented | `Telemetry/WindowsTelemetryService.cs:57-115`; `Telemetry/StartupTelemetryCollector.cs`; `app/SecuritySnapshotService.cs:93-107` |
| FR-TEL-004 | Collect Microsoft Defender status and Windows Firewall profile state. | Implemented | `Telemetry/WindowsTelemetryService.cs:116-188` |
| FR-TEL-005 | Inventory installed and running AI agents from the process list and uninstall registry. | Implemented | `Telemetry/AgentInstallationCollector.cs`; `Telemetry/WindowsTelemetryService.cs:189-192` |
| FR-TEL-006 | Record suspicious-path observations for executables and commands under configured user-writable markers, without scoring them. | Implemented | `Telemetry/WindowsTelemetryService.cs:193-208`; `Config/PlatformOptions.cs:29-30` |
| FR-TEL-007 | Snapshots are collected on demand, reused for `Telemetry:CollectionIntervalSeconds` (default 8) and coalesced behind one lock. | Implemented | `app/SecuritySnapshotService.cs:15-45,164-169` |
| FR-TEL-008 | Each snapshot is persisted to the nine `telemetry_*` tables at most every `Database:TelemetryPersistenceIntervalSeconds` and expired after `Database:TelemetryRetentionDays` (default 7). | Implemented | `Database/TelemetryRepository.cs:15-90,195-215`; `Config/PlatformOptions.cs:8-17` |
| FR-TEL-009 | Report physical-memory pressure for the dashboard. | Implemented | `Telemetry/ResourceMonitor.cs:8` |
| FR-TEL-010 | Continuous background collection independent of any dashboard request. | Partial | Only the scheduler task `telemetry-snapshot` (every 300 s) and `DeviceIntegrityMonitorService` collect without a request (`DeviceShield/ProtectionSchedulerService.cs:20-30`, `Telemetry/DeviceIntegrityMonitorService.cs:13-56`); with `Scheduler:Enabled=false` detection runs only when a client asks |
| FR-TEL-011 | ETW, Windows Event Log, Sysmon and packet telemetry. | Planned | Root `ROADMAP.md` "Security Platform Expansion"; not in code |

### 3.4 Detection and alerts (DET)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-DET-001 | Evaluate all enabled `detection_rules` against one snapshot and drop duplicates by rule, entity type and entity id. | Implemented | `Detection/DetectionEngine.cs:36-70` |
| FR-DET-002 | Twelve rules have evaluators: RS-EXEC-001, RS-PROC-001, RS-PROC-002, RS-NET-002, RS-NET-003, RS-PERSIST-001, RS-PERSIST-002, RS-DEFENSE-001, RS-DEFENSE-002, RS-AGENT-BLOCK-001, RS-AGENT-NET-001, RS-AGENT-CHILD-001. | Implemented | `Detection/DetectionEngine.cs:142-171` |
| FR-DET-003 | Entity risk is the sum of matched rule weights capped at 100; severity bands come from `Detection:*SeverityScore` (default 20/45/70/90). | Implemented | `Detection/DetectionEngine.cs:56-70,590`; `Config/PlatformOptions.cs:35-39` |
| FR-DET-004 | An Administrator can enable or disable a rule; the change and its audit row share one transaction. | Implemented | `app/Api/DetectionRuleEndpoints.cs:11-49` |
| FR-DET-005 | Rules map to ATT&CK techniques; a 14-entry technique catalogue and persisted findings with host, first/last seen and occurrence count are kept. | Implemented | `Database/Migrations/MitreCoverageMigration.cs:5-145`; `Database/MitreRepository.cs:18-85` |
| FR-DET-006 | Findings become `security_events` alerts with de-duplication and occurrence counts. | Implemented | `app/SecuritySnapshotService.cs:135-136`; `Database/EventRepository.cs:9-88` |
| FR-DET-007 | Rule RS-AGENT-MCP-001 is evaluated by the detection engine. | Partial | The rule is seeded (`Database/Migrations/McpGovernanceMigration.cs:30-47`) but has no case in `Detection/DetectionEngine.cs:146-169`; MCP events raise alerts directly from `AgentGovernance/McpGovernanceService.cs:85-94` |
| FR-DET-008 | An Analyst can mark an alert resolved or false positive with a note; the event is kept. | Implemented | `app/Api/ResponseEndpoints.cs:17-18,204-224`; `Response/ResponseService.cs:503-507,877` |
| FR-DET-009 | An Administrator can purge security events and detection findings. | Implemented | `app/Api/LogCommandEndpoints.cs:14-38`; `Database/EventRepository.cs:175-205` (deletes every row, not only reviewed ones) |
| FR-DET-010 | Sigma/YARA import, baseline learning, alert correlation. | Planned | Root `ROADMAP.md`; not in code |

### 3.5 Response actions (RESP)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-RESP-001 | Administrator can start a Defender quick, full or deep (update + full) scan asynchronously. | Implemented | `Response/ResponseService.cs:25-88`; `app/Api/ResponseEndpoints.cs:11,22-48` |
| FR-RESP-002 | Administrator can block or unblock a remote IP with paired inbound and outbound Windows Firewall rules; loopback is refused and blocks are tracked in `ip_blocks`. | Implemented | `Response/ResponseService.cs:89-267` |
| FR-RESP-003 | Administrator can stop a process tree by PID; PID <= 0 and the RoamSentinel process are refused. | Implemented | `Response/ResponseService.cs:288-357`. No protected-process name list is applied here (see R-04) |
| FR-RESP-004 | Administrator can submit a file for "quarantine". | Partial | `Response/ResponseService.cs:359-421` runs `Start-MpScan -ScanType CustomScan` and states that no quarantine is claimed; nothing is moved or deleted by RS |
| FR-RESP-005 | Administrator can disable a startup item (registry Run value, startup-folder file or scheduled task) with recovery metadata in `disabled_startup_items`. | Implemented | `Response/ResponseService.cs:423-502,666-876` |
| FR-RESP-006 | `Response:DryRun=true` makes every action record a dry-run result without executing. | Implemented | `Response/ResponseService.cs:30-32,94-96,291-293`; `Config/PlatformOptions.cs:63` |
| FR-RESP-007 | Privileged actions require both the application role and Windows elevation; denied attempts are recorded. | Implemented | `Response/ResponseService.cs:651-665`; `app/Api/ResponseEndpointAuthorization.cs:8-38` |
| FR-RESP-008 | Each attempt stores actor, status, output, error and before/after JSON in `response_actions`. | Implemented | `Response/ResponseService.cs:612-635`; `Database/Migrations/ResponseControlMigration.cs:5-40` |
| FR-RESP-009 | File actions accept only regular files under the user profile or temp directory (no directories, no reparse points). | Implemented | `Response/ResponseService.cs:919-957` |
| FR-RESP-010 | PowerShell is run with a static script body, parameters passed as `ROAMSENTINEL_PARAM_*` environment variables, name/size/NUL validation and a timeout. | Implemented | `app/Infrastructure/PowerShellRunner.cs:12-90` |
| FR-RESP-011 | Autonomous destructive remediation. | Planned | Declared "not-enabled" in `DeviceShield/PersonalProtectionProfileService.cs` (control `pp-autonomous-remediation`) |

### 3.6 AI-agent and MCP governance (AGT, MCP)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-AGT-001 | Identify AI/developer agents from a database catalogue of 15 entries (10 seeded by migration 2026070408, 5 by 2026092701) using name, path and command-line markers. | Implemented | `AgentGovernance/AgentIdentityService.cs:1-65`; `Database/Migrations/AgentGovernanceMigration.cs`; `Database/Migrations/AgentGovernanceExpansionMigration.cs` |
| FR-AGT-002 | Executable paths carry a trust state trusted / unknown / blocked; an Administrator can authorize, block or unblock a path, with audit. | Implemented | `AgentGovernance/AgentGovernanceService.cs:144-173`; `app/Api/AgentGovernanceEndpoints.cs:11-13,26-125` |
| FR-AGT-003 | Each observation gets a risk score from path trust, user-writable location, unusual public destinations and blocked-but-running state (thresholds in `AgentGovernance:*`). | Implemented | `AgentGovernance/AgentGovernanceService.cs:52-140`; `Config/PlatformOptions.cs:72-87` |
| FR-AGT-004 | Shared hosts (for example `node.exe`) are review-only: whole-executable enforcement is flagged unsafe. | Implemented | `AgentGovernance/AgentGovernanceService.cs:220-241`; `AgentGovernance/AgentIdentityService.cs:57` |
| FR-AGT-005 | Administrator can block an agent executable with outbound and inbound Firewall rules, recorded in `agent_egress_rules`, and reverse it. | Implemented | `Response/ResponseService.cs:268-287,512-611`; `app/Api/AgentGovernanceEndpoints.cs:14-15` (the `*-egress` routes reuse the block/unblock handlers) |
| FR-AGT-006 | "Block unapproved apps" applies the policy to all unapproved agents. | Implemented | `app/Api/AgentGovernanceEndpoints.cs:20-22,127-192`; `public/index.html:176` |
| FR-MCP-001 | An Analyst can post an MCP tool call; it gets verdict Allow, Warn or Block from three regex families (destructive commands, sensitive files, system locations) selected by tool-name keywords, and is stored in `mcp_tool_events`. | Implemented | `AgentGovernance/McpGovernanceService.cs:10-97`; `app/Api/AgentGovernanceEndpoints.cs:17,202-230` |
| FR-MCP-002 | A Block verdict prevents the tool call. | Partial | The verdict is only recorded and raises an alert (`AgentGovernance/McpGovernanceService.cs:83-94`); nothing intercepts the agent or the MCP server |
| FR-MCP-003 | Recent MCP events and an audit summary can be read. | Implemented | `app/Api/AgentGovernanceEndpoints.cs:232-245` |

### 3.7 Threat intelligence (TI)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-TI-001 | Validate and normalise IP, domain and file-hash indicators before any provider call; reject malformed values. | Implemented | `ThreatIntel/ThreatIntelService.cs:30-60`; `tests/RoamSentinel.Tests/ThreatIntelServiceTests.cs:29-46` |
| FR-TI-002 | Resolve in order local IOC, unexpired cache (`ThreatIntel:CacheMinutes`, default 360), then enabled providers; a failing provider does not stop the others. | Implemented | `ThreatIntel/ThreatIntelService.cs:30-137` |
| FR-TI-003 | Adapters exist for VirusTotal v3, AbuseIPDB v2, AlienVault OTX and MISP; all are disabled by default and need `Enabled` plus an API key. | Implemented | `app/Program.cs:175-178`; `Config/PlatformOptions.cs:105-136`; `ThreatIntel/*Provider.cs` |
| FR-TI-004 | An Analyst can add or remove local IOCs (tags, confidence, expiry); changes are audited. | Implemented | `app/Api/ThreatIntelEndpoints.cs:22-27,68-188` |
| FR-TI-005 | Active suspicious/malicious IP indicators feed rule RS-NET-003. | Implemented | `Detection/DetectionEngine.cs:40-42,164-167` |
| FR-TI-006 | MISP TLS verification can be switched off by configuration. | Implemented | `app/Program.cs:145-159` (see R-08) |

### 3.8 Device Integrity (DI)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-DI-001 | Collect an inventory of drivers, installed software, registry persistence, monitored files (`Telemetry:MonitoredFileDirectories`, limit `DeviceIntegrityFileLimit`), services, scheduled tasks, firewall profiles, listeners and PowerShell logging posture. | Implemented | `Telemetry/DeviceIntegrityInventoryService.cs:1-315`; `app/Api/DeviceIntegrityEndpoints.cs:11-16` |
| FR-DI-002 | A background service re-collects every `Telemetry:DeviceIntegrityIntervalSeconds` (default 300), stores baselines and emits added/changed/removed events when collection had no errors. | Implemented | `Telemetry/DeviceIntegrityMonitorService.cs:13-56`; `Database/Migrations/DeviceIntegrityMigration.cs` |
| FR-DI-003 | Events become findings with status open, expected, suppressed or resolved; an Analyst can change status with a note (<= 500 characters). | Implemented | `Database/DeviceIntegrityFindingRepository.cs:14-90`; `app/Api/DeviceIntegrityEndpoints.cs:28-74` |

### 3.9 RS CodeGate (CG)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-CG-001 | Evaluate pasted/inline content and return verdict allow, warn or block (block at risk >= 80, warn at >= 30). The schema also allows needs_review, which no code path produces; not_evaluated is produced for empty inline content and for a path that does not exist. | Implemented | `CodeGate/CodeGateModule.cs:81-133,140-162`; `Database/CodeGateRepository.cs:203-204`; `Database/Migrations/ProtectionFindingsCodeGateMigration.cs` |
| FR-CG-002 | Scan a file or directory (at most 500 files, 1,000,000 bytes per text file, reparse points skipped), store submission, findings (redacted evidence) and content SHA-256. | Implemented | `CodeGate/CodeGateModule.cs:29-30,135-224,544`; `app/Api/ModuleEndpoints.cs:109-139` |
| FR-CG-003 | Built-in rules CG-SECRET-001/002, CG-SCRIPT-001, CG-DEPLOY-001/002/003, CG-DEPENDENCY-001/002, CG-PRIVACY-001, plus CG-SIZE-001, CG-PATH-001 and CG-FILE-001 housekeeping findings. | Implemented | `CodeGate/CodeGateModule.cs:100-210,295-395` |
| FR-CG-004 | Record a Git push (repository, ref, branch, old/new revision, changed files, verdict) from the CLI or API. | Implemented | `CodeGate/CodeGateModule.cs:232-277`; `app/Program.cs:271-306`; `app/Api/ModuleEndpoints.cs:141-175` |
| FR-CG-005 | Import an offline bundle (types codegate-rules, dependency-advisory-cache, ioc-bundle) with optional expected SHA-256; a codegate-rules bundle compiles its regex rules and activates them for later scans. | Implemented | `CodeGate/CodeGateBundleService.cs:12-165`; `app/Program.cs:308-331`; `app/Api/ModuleEndpoints.cs:235-273` |
| FR-CG-006 | Bundle signatures are verified. | Partial | The `signature` text is stored and `verified` is always written as true (`CodeGate/CodeGateBundleService.cs:50,101-102`); no signature check exists. Advisory and IOC bundles are recorded only, never applied |
| FR-CG-007 | An Analyst can list submissions and Git pushes, open row details and download three CSV exports (limit up to 5000). | Implemented | `app/Api/ModuleEndpoints.cs:38-76,177-233,275-411` |
| FR-CG-008 | Scripts install and test `pre-receive` / `post-receive` Git hooks with a per-repository policy file, record approvals and export evidence. | Implemented | `scripts/Install-CodeGateGitHook.ps1`, `scripts/Test-CodeGateGitHookPolicy.ps1`, `scripts/Approve-CodeGateGitHookPolicy.ps1`, `scripts/Invoke-RoamSentinelCodeGateGitHook.ps1`, `scripts/git-hooks/` |
| FR-CG-009 | A staging gate script scans a path and fails on block (and optionally warn). | Implemented | `scripts/Invoke-RoamSentinelStagingGate.ps1` |
| FR-CG-010 | Clone/pull, ZIP, USB and package-install intake paths; dependency advisory matching; sandbox analysis. | Planned | Root `ROADMAP.md` "RS CodeGate Expansion"; BROADENED_SCOPE (archived) |

### 3.10 MobileBridge (MOB)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-MOB-001 | An Administrator can create a 6-digit pairing code valid 10 minutes (stored hashed) and get an `rs://pair?c=...&b=...` payload. | Implemented | `MobileBridge/MobileBridgeService.cs:12-27,206-212`; `app/Api/MobileBridgeEndpoints.cs:24-51` |
| FR-MOB-002 | A device enrols with the code and receives a random device token (stored as SHA-256 only). | Implemented | `MobileBridge/MobileBridgeService.cs:30-63,214-224` |
| FR-MOB-003 | Heartbeat, app inventory (<= 2000 apps) and findings (<= 500 per batch) are accepted with the device id and token; heartbeats are risk-scored. | Implemented | `MobileBridge/MobileBridgeService.cs:65-120`; `Database/MobileDeviceRepository.cs:206,359` |
| FR-MOB-004 | Mobile network events and mobile policy are collected and enforced. | Partial | Tables `mobile_network_events` and `mobile_policy` exist and are read by the dashboard (`Database/MobileDeviceRepository.cs:522,553`) but no route or service writes network events or changes the policy row seeded by `Database/Migrations/MobileBridgeMigration.cs` |
| FR-MOB-005 | A packaged phone companion application. | Planned | `public/index.html` pairing note: "No packaged phone companion is included yet." |

### 3.11 Scheduler, app activity, malware posture, insider risk, modules (SCH, APP, MAL, INS, MOD)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-SCH-001 | A hosted scheduler runs six tasks: telemetry-snapshot (300 s), app-activity (900 s), malware-posture (1800 s), quick-scan, full-scan and weekly-review, tracking due state, success and failure counts in `protection_scheduler_tasks`. | Implemented | `DeviceShield/ProtectionSchedulerService.cs:16-90,100-214` |
| FR-SCH-002 | Scheduled quick and full Defender scans exist but are off unless `Scheduler:EnableScheduledQuickScan` / `EnableScheduledFullScan` are set. | Implemented | `Config/PlatformOptions.cs:158-159` |
| FR-SCH-003 | `RoamSentinel.exe --scheduler-status [--json] [--output <file>]` exports scheduler health. | Implemented | `app/Program.cs:333-371` |
| FR-APP-001 | Index installed apps with run and network observations and recommend review of apps unused for 60 days (`review-unused`, `unused-but-active`). | Implemented | `AppActivity/AppActivityService.cs:13-60`; `Database/AppActivityRepository.cs:10,226-275` |
| FR-MAL-001 | Import Defender threat history (`Get-MpThreatDetection`) and hash up to 50 suspicious files of at most 200 MB. | Implemented | `MalwareGuard/MalwareGuardService.cs:11-100` |
| FR-MAL-002 | Detect ransomware behaviour. | Planned | Capability string `ransomware-behavior-indicators` is registered (`DeviceShield/DeviceShieldModule.cs:17`) but no code implements it |
| FR-INS-001 | Compute an insider-risk summary from failed logins, denied/failed responses, high alerts and risky running agents. | Partial | `InsiderRisk/InsiderRiskModule.cs:25-88`. The module registers six capabilities as "active" (`:11-19`) including user-activity baseline, unusual file access, mass copy and unusual login that have no implementation |
| FR-MOD-001 | Register eight product modules and publish a module-experience manifest of workspaces and views. | Implemented | `app/Program.cs:57-65`; `app/Modules/ModuleExperienceService.cs:30-207`; `app/Api/ModuleEndpoints.cs:12-23` |
| FR-MOD-002 | Publish a personal-protection profile listing controls and their status. | Implemented | `DeviceShield/PersonalProtectionProfileService.cs:20-72` |

### 3.12 Data, backup, logging and settings (DB, BKP, LOG)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-DB-001 | SQLite with foreign keys on, WAL journaling, pooled connections and busy timeout; 18 versioned migrations run in order inside transactions before HTTP starts and are recorded in `schema_migrations`. | Implemented | `Database/SqliteConnectionFactory.cs:42-64`; `Database/Migrations/DatabaseMigrationRunner.cs:9-66`; `app/Program.cs:77-95,189` |
| FR-DB-002 | Domain writes and their `audit_log` row share one transaction. | Implemented | `Database/AuditSql.cs`; e.g. `Database/SystemSettingsRepository.cs:53-82` |
| FR-DB-003 | Legacy JSON stores (`events.jsonl`, `agent-policy.json`, `ip-blocks.json`) are imported once. | Implemented | `Database/LegacyDataImporter.cs:19-60` |
| FR-DB-004 | An Administrator can set three whitelisted integer settings (`dashboard.refresh_interval_ms`, `logs.retention_days`, `telemetry.retention_days`) with range checks and audit. | Partial | `Database/SystemSettingsRepository.cs:10-92`; `app/Api/SettingsCommandEndpoints.cs:15-49`. The stored values are not read by any runtime code, and the dashboard does not call the route |
| FR-BKP-001 | An Administrator can download a ZIP with a consistent `roamsentinel.db`, `manifest.json` (SHA-256, migration, `containsSecrets=false`) and `RESTORE.txt`; the export is audited. | Implemented | `Database/BackupExportService.cs:16-120`; `app/Api/BackupEndpoints.cs:17-38` |
| FR-BKP-002 | Restore validates product name, SHA-256 and SQLite `integrity_check`, keeps a `.before-restore-<time>` safety copy and replaces the database (API: Administrator, upload <= 1 GiB). | Implemented | `Database/BackupExportService.cs:122-225,277-297`; `app/Api/BackupEndpoints.cs:40-76` |
| FR-BKP-003 | CLI `--export-backup <dir>` and `--restore-backup <zip>`. | Implemented | `app/Program.cs:192-236` |
| FR-LOG-001 | Write JSON lines to `app.log`, `security.log`, `response.log`, `error.log`; remove files older than `StructuredLogging:RetentionDays` (default 7) at startup. | Implemented | `Logs/StructuredLogService.cs:38-138` |
| FR-LOG-002 | Log every completed API write and return a generic 500 for unhandled exceptions. | Implemented | `app/Security/StructuredRequestMiddleware.cs:7-58` |
| FR-LOG-003 | Send CSP, X-Frame-Options DENY, nosniff, no-referrer, a restrictive Permissions-Policy and `Cache-Control: no-store` on `/api`. | Implemented | `app/Security/SecurityHeadersMiddleware.cs:7-25` |

### 3.13 User interfaces, operations and DevHub (UI, OPS, DEV)
| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-UI-001 | The browser dashboard at `/` offers four workspaces (Protect, Govern, DevOps, Admin) selected by the "Active Bundle" list and 18 view tabs. | Implemented | `public/index.html:14-34,183-219`; `app/Program.cs:389-406` |
| FR-UI-002 | A theme button cycles System / light / dark and remembers the choice in `localStorage`. | Implemented | `public/index.html:32`; `public/app.js:27,283-286` |
| FR-UI-003 | "RS Console" is a WPF window hosting the same dashboard in WebView2 at the fixed address `http://127.0.0.1:5117/?mode=desktop`, with developer tools disabled and navigation limited to that origin. | Implemented | `Console/MainWindow.xaml:5-9`; `Console/MainWindow.xaml.cs:20-50` |
| FR-UI-004 | Fourteen read-only section endpoints under `/api/dashboard`. | Implemented | `Dashboard/DashboardSectionEndpoints.cs:10-24` |
| FR-OPS-001 | Run as the Windows Service named `RoamSentinel`. | Implemented | `app/Program.cs:31-34` |
| FR-OPS-002 | `Publish-RoamSentinel.ps1` builds Workstation, AgentOnly or CodeGateVm profiles and writes and validates `install-profile.json`. | Implemented | `scripts/Publish-RoamSentinel.ps1:1-75`; `scripts/Test-PublishOutput.ps1` |
| FR-OPS-003 | `Install-RoamSentinelService.ps1` installs files, creates an automatic service with restart-on-failure and shortcuts; `Uninstall-RoamSentinelService.ps1` removes the service and keeps ProgramData. | Implemented | `scripts/Install-RoamSentinelService.ps1:56-119`; `scripts/Uninstall-RoamSentinelService.ps1` |
| FR-OPS-004 | Evidence export, offline-VM readiness, release rehearsal and release-gate scripts. | Implemented | `scripts/Invoke-RoamSentinelEvidenceExport.ps1`, `scripts/Test-OfflineVmReadiness.ps1`, `scripts/Invoke-OfflineVmReleaseRehearsal.ps1`, `scripts/Invoke-RoamSentinelReleaseGate.ps1` |
| FR-OPS-005 | Signed MSI/MSIX installer, code signing, update channel and rollback manager. | Planned | INSTALLER_READINESS and COMMERCIAL_READINESS_REVIEW (archived); not in code |
| FR-DEV-001 | The DevOps workspace shows C:\dev hub status (apps, claims, cycles, reports, last push) and an Administrator can trigger a push or pull sync script. | Implemented | `app/DevOps/DevHubStatusService.cs:8-72`; `app/Api/DevOpsEndpoints.cs:10-44`. Hard-coded to `C:\dev` (see R-07) |
| FR-PLN-001 | RS Control (fleet management plane), multi-host transport, cloud/XDR integrations, notification channels. | Planned | RSAS-v1.0 §6.3 (archived); ROADMAP (archived) |

## 4. Non-functional requirements
| ID | Requirement | Status | Source |
|---|---|---|---|
| NFR-SEC-001 | The HTTP listener binds loopback only. | Implemented | `Config/PlatformConfiguration.cs:37-42` |
| NFR-SEC-002 | Token and CSRF comparisons use a fixed-time byte comparison after a length check (the length can therefore leak). | Implemented | `app/Security/LocalSessionService.cs:188-201` |
| NFR-SEC-003 | Request inputs are length/format validated and SQL uses parameters. | Partial | Seen in `app/Security/InputValidator.cs`, `Database/SystemSettingsRepository.cs:58-72`, `Database/BackupExportService.cs`; not every repository was audited line by line |
| NFR-SEC-004 | Session cookie carries `Secure`. | Partial | `Secure = false` (`app/Security/LocalSessionService.cs:51`); the origin is plain HTTP on loopback |
| NFR-SEC-005 | Secrets are not committed; tokens and API keys are configuration values, not database rows, so the database copy in a backup does not hold them. | Implemented | `.env.example` lists names only; `Database/BackupExportService.cs:35,51` (the manifest field `containsSecrets=false` is a fixed literal, not the result of a scan) |
| NFR-AUD-001 | State changes are audited in SQLite and in structured logs. | Implemented | `Database/AuditSql.cs`; `Logs/StructuredLogService.cs` |
| NFR-REL-001 | Service restarts after failure (5 s, 15 s, 60 s). | Implemented | `scripts/Install-RoamSentinelService.ps1:96-99` |
| NFR-REL-002 | Migrations are idempotent and a restore is checksum- and integrity-validated. | Implemented | `Database/Migrations/DatabaseMigrationRunner.cs:15-42`; `Database/BackupExportService.cs:159-180` |
| NFR-PERF-001 | PowerShell and DB commands have configurable timeouts; collection is single-flight and cached. | Implemented | `Config/PlatformOptions.cs:11-26`; `app/SecuritySnapshotService.cs:15-45` |
| NFR-PERF-002 | Healthy start within 30 s and event-to-decision under 5 s on reference hardware. | Planned | RSAS-v1.0 §26 (archived); no benchmark in the repository |
| NFR-PORT-001 | Windows 10 or later, x64 publish profile, .NET 10. | Implemented | `RoamSentinel.csproj:4`; `scripts/Publish-RoamSentinel.ps1:3-4` |
| NFR-OFF-001 | Core detection and CodeGate work without internet; external providers are optional and default off. | Implemented | `Config/PlatformOptions.cs:105-136`; `docs/OFFLINE_VM_DEPLOYMENT.md` |
| NFR-ACC-001 | Light and dark themes meet a readable-contrast check. | Implemented | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:22-47` |
| NFR-MNT-001 | Automated tests cover the main modules (96 test methods, 106 executed cases). | Partial | See `TEST_PLAN.md` for gaps |

## 5. Constraints and assumptions
- The Windows account, OS and local administrators are trusted (`SECURITY_MODEL.md` "Security Objective", verified as consistent with code).
- Response actions need Windows elevation; the service identity and its rights are not set by the installer (`scripts/Install-RoamSentinelService.ps1:88-95`). To be confirmed by owner: intended service account.
- Telemetry quality depends on PowerShell, CIM and Windows security descriptors; protected paths may be blank.
- Proprietary licence placeholder (`LICENSE`).

## 6. Traceability index
Test case IDs are defined in `TEST_PLAN.md` section 3.
| Area | IDs | Test cases |
|---|---|---|
| Authentication and access | FR-AUTH-001..009 | TC-066, TC-082, TC-083 |
| Configuration | FR-CFG-001..005 | TC-077..TC-081 |
| Telemetry | FR-TEL-001..011 | TC-040, TC-087 |
| Detection and alerts | FR-DET-001..010 | TC-031, TC-039, TC-041..TC-043, TC-055, TC-058..TC-065 |
| Response | FR-RESP-001..011 | TC-035, TC-037, TC-038, TC-068, TC-084 |
| Agent and MCP governance | FR-AGT-001..006, FR-MCP-001..003 | TC-001..TC-011, TC-028..TC-030, TC-032..TC-034, TC-070 |
| Threat intelligence | FR-TI-001..006 | TC-056, TC-090..TC-096 |
| Device Integrity | FR-DI-001..003 | TC-045, TC-046, TC-088, TC-089 |
| CodeGate | FR-CG-001..010 | TC-017, TC-021..TC-023, TC-026, TC-047..TC-052, TC-069, TC-073, TC-074 |
| MobileBridge | FR-MOB-001..005 | TC-018, TC-075, TC-076 |
| Scheduler, app activity, malware, insider, modules | FR-SCH, FR-APP, FR-MAL, FR-INS, FR-MOD | TC-012..TC-014, TC-019, TC-020, TC-057, TC-067, TC-071, TC-072 |
| Data, backup, logging | FR-DB, FR-BKP, FR-LOG | TC-027, TC-036, TC-044, TC-053, TC-054, TC-086 |
| UI, operations, DevHub | FR-UI, FR-OPS, FR-DEV | TC-015, TC-016, TC-023..TC-025 (FR-DEV-001 has no test) |
| Non-functional | NFR-* | TC-015, TC-085 and as listed above |

## Open questions
- To be confirmed by owner: Who owns this application (name or role for the header Owner field)?
- To be confirmed by owner: Is unauthenticated read access to all `GET /api/*` routes (including logs, audit log and DevHub summary) intended, or should reads require a Viewer session (Q-01)?
- To be confirmed by owner: Which Windows account should the `RoamSentinel` service run as, and where should service-level tokens be provisioned (Q-02)?
- To be confirmed by owner: Should the DevHub status and sync feature (FR-DEV-001) stay inside a security product (Q-03)?
- To be confirmed by owner: Should `ILocalSecretStore` (DPAPI) be wired to tokens and API keys, or removed (Q-04)?
- To be confirmed by owner: Are the registered-but-unimplemented capabilities (Insider Risk baseline/login/file-access, ransomware indicators, mobile policy enforcement) to be relabelled "planned" in the module registry (Q-05)?

## Sources
- Code: `app/Program.cs`, `app/Api/*.cs`, `app/Security/*.cs`, `app/SecuritySnapshotService.cs`, `Config/*.cs`, `Core/*.cs`, `Detection/DetectionEngine.cs`, `Response/ResponseService.cs`, `Telemetry/*.cs`, `ThreatIntel/*.cs`, `AgentGovernance/*.cs`, `CodeGate/*.cs`, `MobileBridge/*.cs`, `DeviceShield/*.cs`, `AppActivity/*.cs`, `MalwareGuard/*.cs`, `InsiderRisk/*.cs`, `Database/**/*.cs`, `Dashboard/*.cs`, `Console/*`, `public/index.html`, `public/app.js`, `scripts/*.ps1`, `tests/RoamSentinel.Tests/*.cs`.
- Existing documents absorbed: root `README.md`, `ARCHITECTURE.md`, `SECURITY_MODEL.md`, `ADMIN_GUIDE.md`, `INSTALL.md`, `TESTING.md`, `ROADMAP.md`; `docs/DETECTION_ENGINE.md`, `docs/TELEMETRY_ENGINE.md`, `docs/THREAT_INTELLIGENCE.md`, `docs/MITRE_ATTACK_MAPPING.md`, `docs/PASS8..12`, BROADENED_SCOPE (archived), `docs/RSAS-v1.0.md`. Claims that failed verification are listed in `RETIREMENT.md` section 4.
