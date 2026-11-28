# API and Route Reference — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | API and Route Reference · pack item 4 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
This document lists every HTTP route the RoamSentinel process serves, the command-line switches of the same executable, and the outbound calls the app makes. It is derived from the `Map*` calls in `app/Api/*.cs` and `Dashboard/DashboardSectionEndpoints.cs`. Requirements are in `SRS.md`; the security consequences are in `SECURITY.md`.

All statuses below are Implemented unless a row says otherwise. Nothing here was exercised by running the app; the route inventory (101 routes plus the static fallback) comes from reading the source.

## 2. Conventions
- Base address: `http://127.0.0.1:5117` (loopback only, validated at `Config/PlatformConfiguration.cs:37-42`). No TLS.
- Format: JSON request and response bodies, except backup export (ZIP download), backup restore (multipart upload) and the three CodeGate CSV reports.
- Roles, lowest to highest: Viewer, Analyst, Administrator. An anonymous caller is treated as Viewer rank. Tokens are configured under `AccessControl:ViewerToken`, `AccessControl:AnalystToken`, `AccessControl:AdministratorToken`; `Response:OperatorToken` is the fallback Administrator token (key names only; values are never documented).
- Sign-in: `POST /api/auth/login` sets the HttpOnly, SameSite=Strict cookie `RoamSentinel.Session` (not Secure). The session lives 30 minutes in memory. Every state-changing request must carry the header `X-RoamSentinel-CSRF` with the value returned by login or `GET /api/auth/session`. Login and the four mobile ingest routes are the only POSTs exempt from session and CSRF (`app/Security/ApiSecurityMiddleware.cs:53-60`).
- Reads: 60 of the 65 `GET` routes are served without a session; the five CodeGate detail and CSV routes need Analyst. A contract test asserts that 12 of the anonymous routes answer 200 (TC-066 in `TEST_PLAN.md`). This is risk R-01 in `SECURITY.md`.
- Errors: 400, 401 and 403 return `{"error": "..."}`; response actions return `ActionResultDto {ok, output, error}` and answer 400 on failure and 403 when the role is missing (the denial is also written to `response_actions`, `app/Api/ResponseEndpointAuthorization.cs:20-34`).
- "Elevation" means the Windows process must run elevated; the response service refuses otherwise (`Response/ResponseService.cs`, `RequireAdministrator`).
- Input validation: identifiers use the pattern in `app/Security/InputValidator.cs:24`; paths must be absolute (`:20`); string and list limits are shown per route.
- Security headers on every response: CSP, no-store for `/api/*` (`app/Security/SecurityHeadersMiddleware.cs:7-25`).

## 3. Route table
101 routes: 65 GET and 36 POST. Group counts: legacy reads 28, dashboard 14, auth 3, response actions 8, agent governance 10, rule toggle 1, threat intel 3, logs purge 1, settings 1, backup 2, modules and CodeGate 18, device integrity 4, mobile bridge 6, DevOps 2. The static front end (`public/`) is served by a fallback route (not counted).

Source column: the `Map*` line of the registration. "Analyst" means Analyst or above, "Administrator" means Administrator.

| Method | Path | Auth or role | Input | Output | Source |
|---|---|---|---|---|---|
| GET | `/api/summary` | None (anonymous allowed) | - | Posture summary | `app/Api/LegacyReadEndpoints.cs:12` |
| GET | `/api/connections` | None (anonymous allowed) | - | Connections with risk | `app/Api/LegacyReadEndpoints.cs:13` |
| GET | `/api/processes` | None (anonymous allowed) | - | Processes with risk | `app/Api/LegacyReadEndpoints.cs:14` |
| GET | `/api/performance` | None (anonymous allowed) | - | Memory and heavy-process view | `app/Api/LegacyReadEndpoints.cs:15` |
| GET | `/api/startup` | None (anonymous allowed) | - | Startup entries | `app/Api/LegacyReadEndpoints.cs:16` |
| GET | `/api/defender` | None (anonymous allowed) | - | Defender status | `app/Api/LegacyReadEndpoints.cs:17` |
| GET | `/api/firewall` | None (anonymous allowed) | - | Firewall profiles | `app/Api/LegacyReadEndpoints.cs:18` |
| GET | `/api/services` | None (anonymous allowed) | - | Services | `app/Api/LegacyReadEndpoints.cs:19` |
| GET | `/api/scheduled-tasks` | None (anonymous allowed) | - | Scheduled tasks | `app/Api/LegacyReadEndpoints.cs:20` |
| GET | `/api/installed-agents` | None (anonymous allowed) | - | Installed AI agents | `app/Api/LegacyReadEndpoints.cs:21` |
| GET | `/api/suspicious-paths` | None (anonymous allowed) | - | Suspicious path observations | `app/Api/LegacyReadEndpoints.cs:22` |
| GET | `/api/process-tree` | None (anonymous allowed) | - | Process tree | `app/Api/LegacyReadEndpoints.cs:23` |
| GET | `/api/telemetry/snapshot` | None (anonymous allowed) | - | Raw telemetry snapshot | `app/Api/LegacyReadEndpoints.cs:24` |
| GET | `/api/alerts` | None (anonymous allowed) | - | Alerts | `app/Api/LegacyReadEndpoints.cs:25` |
| GET | `/api/detections` | None (anonymous allowed) | - | Unified detection result | `app/Api/LegacyReadEndpoints.cs:26` |
| GET | `/api/detection/rules` | None (anonymous allowed) | - | Rules with ATT&CK mappings | `app/Api/LegacyReadEndpoints.cs:27` |
| GET | `/api/mitre/events` | None (anonymous allowed) | Query: tactic, technique, severity, host, from, to, limit | Mapped ATT&CK events | `app/Api/LegacyReadEndpoints.cs:28` |
| GET | `/api/mitre/techniques` | None (anonymous allowed) | - | ATT&CK catalogue | `app/Api/LegacyReadEndpoints.cs:29` |
| GET | `/api/threat-intel/providers` | None (anonymous allowed) | - | Provider enabled/configured flags | `app/Api/LegacyReadEndpoints.cs:30` |
| GET | `/api/threat-intel/iocs` | None (anonymous allowed) | - | Local and cached IOCs | `app/Api/LegacyReadEndpoints.cs:33` |
| GET | `/api/logs` | None (anonymous allowed) | - | Recent security events | `app/Api/LegacyReadEndpoints.cs:36` |
| GET | `/api/audit` | None (anonymous allowed) | - | Recent audit entries | `app/Api/LegacyReadEndpoints.cs:37` |
| GET | `/api/response/actions` | None (anonymous allowed) | - | Recent response actions | `app/Api/LegacyReadEndpoints.cs:38` |
| GET | `/api/config` | None (anonymous allowed) | - | Dashboard thresholds | `app/Api/LegacyReadEndpoints.cs:39` |
| GET | `/api/database/status` | None (anonymous allowed) | - | Provider and latest migration | `app/Api/LegacyReadEndpoints.cs:40` |
| GET | `/api/policies` | None (anonymous allowed) | - | Policy review (agent paths, IP blocks, policy catalogue) | `app/Api/LegacyReadEndpoints.cs:41` |
| GET | `/api/agents` | None (anonymous allowed) | - | Governed agents and policy | `app/Api/LegacyReadEndpoints.cs:42` |
| GET | `/api/agents/catalog` | None (anonymous allowed) | - | Agent catalogue | `app/Api/LegacyReadEndpoints.cs:43` |
| GET | `/api/dashboard/security-overview` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:11` |
| GET | `/api/dashboard/live-processes` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:12` |
| GET | `/api/dashboard/network-connections` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:13` |
| GET | `/api/dashboard/alerts` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:14` |
| GET | `/api/dashboard/mitre-attack` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:15` |
| GET | `/api/dashboard/ai-agent-governance` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:16` |
| GET | `/api/dashboard/mobile-devices` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:17` |
| GET | `/api/dashboard/app-activity` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:18` |
| GET | `/api/dashboard/malware-guard` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:19` |
| GET | `/api/dashboard/threat-intel` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:20` |
| GET | `/api/dashboard/response-history` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:21` |
| GET | `/api/dashboard/settings` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:22` |
| GET | `/api/dashboard/scheduler` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:23` |
| GET | `/api/dashboard/audit-log` | None (anonymous allowed) | - | Read model for the section | `Dashboard/DashboardSectionEndpoints.cs:24` |
| GET | `/api/auth/session` | None | - | `{authenticated, role, csrfToken, expiresAt}`; role Viewer when not signed in | `app/Api/AuthenticationEndpoints.cs:11` |
| POST | `/api/auth/login` | None; loopback caller only | `{token}` (1-512 chars) | Session DTO plus cookie `RoamSentinel.Session`; 400 bad input, 401 wrong token or non-loopback | `app/Api/AuthenticationEndpoints.cs:15` |
| POST | `/api/auth/logout` | Valid session plus CSRF header (not exempt in the middleware); Viewer rank | - | `{loggedOut:true}`; clears cookie | `app/Api/AuthenticationEndpoints.cs:16` |
| POST | `/api/actions/scan` | Administrator + Windows elevation | `{type}`: quick, full or deep | ActionResultDto | `app/Api/ResponseEndpoints.cs:11` |
| POST | `/api/actions/block-ip` | Administrator + elevation | `{ipAddress}` (<= 64 chars, must parse as IP, not loopback) | ActionResultDto | `app/Api/ResponseEndpoints.cs:12` |
| POST | `/api/actions/unblock-ip` | Administrator + elevation | `{ipAddress}` | ActionResultDto | `app/Api/ResponseEndpoints.cs:13` |
| POST | `/api/actions/kill-process` | Administrator + elevation | `{processId}` (> 0) | ActionResultDto | `app/Api/ResponseEndpoints.cs:14` |
| POST | `/api/actions/quarantine-file` | Administrator + elevation | `{path}` absolute path | ActionResultDto (Defender custom scan only) | `app/Api/ResponseEndpoints.cs:15` |
| POST | `/api/actions/disable-startup` | Administrator + elevation | `{name, source, command}` | ActionResultDto | `app/Api/ResponseEndpoints.cs:16` |
| POST | `/api/actions/resolve-alert` | Analyst | `{alertId, note}` (id identifier pattern, note <= 4000) | ActionResultDto | `app/Api/ResponseEndpoints.cs:17` |
| POST | `/api/actions/false-positive` | Analyst | `{alertId, note}` | ActionResultDto | `app/Api/ResponseEndpoints.cs:18` |
| POST | `/api/actions/authorize-agent` | Administrator | `{path}` absolute | ActionResultDto; trust state trusted | `app/Api/AgentGovernanceEndpoints.cs:11` |
| POST | `/api/actions/block-agent` | Administrator + elevation | `{path}` | ActionResultDto; blocks path and adds firewall rules | `app/Api/AgentGovernanceEndpoints.cs:12` |
| POST | `/api/actions/unblock-agent` | Administrator + elevation | `{path}` | ActionResultDto | `app/Api/AgentGovernanceEndpoints.cs:13` |
| POST | `/api/actions/block-agent-egress` | Administrator + elevation | `{path}` | Same handler as block-agent | `app/Api/AgentGovernanceEndpoints.cs:14` |
| POST | `/api/actions/unblock-agent-egress` | Administrator + elevation | `{path}` | Same handler as unblock-agent | `app/Api/AgentGovernanceEndpoints.cs:15` |
| POST | `/api/actions/enforce-agent-policy` | Administrator + elevation | none | ActionResultDto summarising blocks | `app/Api/AgentGovernanceEndpoints.cs:20-22` |
| GET | `/api/v1/agents/egress-rules` | None | - | Active egress rules | `app/Api/AgentGovernanceEndpoints.cs:16` |
| POST | `/api/v1/agents/mcp-events` | Analyst | `{agentKey, serverName, toolName, argumentsJson, resultSummary?, processId?}`; key/tool <= 128, args <= 100000 | McpToolCallEventDto with verdict | `app/Api/AgentGovernanceEndpoints.cs:17` |
| GET | `/api/v1/agents/mcp-events` | None | Query: limit (1-500, default 100) | Recent MCP events | `app/Api/AgentGovernanceEndpoints.cs:18` |
| GET | `/api/v1/agents/mcp-summary` | None | Query: limit (1-500, default 50) | MCP audit summary | `app/Api/AgentGovernanceEndpoints.cs:19` |
| POST | `/api/detection/rules/{ruleId}/enabled` | Administrator | `{enabled}`; ruleId identifier pattern | Updated rule | `app/Api/DetectionRuleEndpoints.cs:11` |
| POST | `/api/threat-intel/enrich` | Analyst | `{indicator, indicatorType}` (<= 2048 / 32) | Enrichment result with observations | `app/Api/ThreatIntelEndpoints.cs:22` |
| POST | `/api/threat-intel/local-iocs` | Analyst | `LocalIocRequest`: indicator, indicatorType, reputation, confidence, description (<= 4000), tags (<= 128 each), expiresAt | Stored IOC | `app/Api/ThreatIntelEndpoints.cs:25` |
| POST | `/api/threat-intel/local-iocs/remove` | Analyst | `{indicator, indicatorType}` | Result | `app/Api/ThreatIntelEndpoints.cs:28` |
| POST | `/api/logs/purge` | Administrator | none | ActionResultDto with purged count (all security events and findings) | `app/Api/LogCommandEndpoints.cs:10` |
| POST | `/api/settings/{key}` | Administrator | `{value}` (<= 16 chars); key one of three whitelisted names | SystemSettingDto; 400 on unsupported key or range | `app/Api/SettingsCommandEndpoints.cs:11` |
| POST | `/api/backup/export` | Administrator | none | ZIP download `RoamSentinel-backup-<yyyyMMdd-HHmmss>.zip` | `app/Api/BackupEndpoints.cs:11` |
| POST | `/api/backup/restore` | Administrator | multipart form field `backup` (ZIP, <= 1 GiB) | BackupRestoreDto; 400 on invalid archive | `app/Api/BackupEndpoints.cs:12` |
| GET | `/api/modules` | None | - | Registered modules (8) | `app/Api/ModuleEndpoints.cs:12` |
| GET | `/api/v1/module-experiences` | None | - | Workspace/view manifest | `app/Api/ModuleEndpoints.cs:16` |
| GET | `/api/modules/insider-risk` | None | - | Insider-risk summary | `app/Api/ModuleEndpoints.cs:20` |
| GET | `/api/v1/device-shield/personal-protection` | None | - | Personal-protection profile | `app/Api/ModuleEndpoints.cs:24` |
| GET | `/api/v1/scheduler` | None | - | Scheduler dashboard | `app/Api/ModuleEndpoints.cs:28` |
| POST | `/api/modules/codegate/scan` | Analyst | `{source, revision, importPath}` (first field carries the content) | Verdict, risk, finding texts | `app/Api/ModuleEndpoints.cs:32` |
| POST | `/api/v1/codegate/scan-path` | Analyst | `{path, source, revision}` | Submission with findings | `app/Api/ModuleEndpoints.cs:35` |
| GET | `/api/v1/codegate/submissions` | None | Query: limit (1-500, default 100) | Recent submissions | `app/Api/ModuleEndpoints.cs:38` |
| GET | `/api/v1/codegate/submissions/{submissionId}` | Analyst | - | Submission detail | `app/Api/ModuleEndpoints.cs:43` |
| POST | `/api/v1/codegate/git-push` | Analyst | `CodeGateGitPushRequest` | Git push audit | `app/Api/ModuleEndpoints.cs:46` |
| GET | `/api/v1/codegate/git-pushes` | None | Query: limit (1-500, default 100) | Recent pushes | `app/Api/ModuleEndpoints.cs:49` |
| GET | `/api/v1/codegate/git-pushes/{auditId}` | Analyst | - | Push detail | `app/Api/ModuleEndpoints.cs:54` |
| POST | `/api/v1/codegate/offline-bundles/import` | Administrator | `{path, expectedSha256}` | Bundle record | `app/Api/ModuleEndpoints.cs:57` |
| GET | `/api/v1/codegate/offline-bundles` | None | Query: limit (1-500, default 100) | Recent bundles | `app/Api/ModuleEndpoints.cs:60` |
| GET | `/api/v1/codegate/rules` | None | - | Active imported rules | `app/Api/ModuleEndpoints.cs:65` |
| GET | `/api/v1/codegate/reports/submissions.csv` | Analyst | Query: limit (1-5000, default 1000) | CSV file | `app/Api/ModuleEndpoints.cs:69` |
| GET | `/api/v1/codegate/reports/git-pushes.csv` | Analyst | Query: limit (1-5000) | CSV file | `app/Api/ModuleEndpoints.cs:72` |
| GET | `/api/v1/codegate/reports/offline-bundles.csv` | Analyst | Query: limit (1-5000) | CSV file | `app/Api/ModuleEndpoints.cs:75` |
| GET | `/api/v1/device-integrity` | None | - | Fresh inventory (runs collectors on each call) | `app/Api/DeviceIntegrityEndpoints.cs:11` |
| GET | `/api/v1/device-integrity/events` | None | Query: limit (1-500, default 100) | Change events | `app/Api/DeviceIntegrityEndpoints.cs:18` |
| GET | `/api/v1/device-integrity/findings` | None | Query: limit (1-500, default 100) | Findings | `app/Api/DeviceIntegrityEndpoints.cs:23` |
| POST | `/api/v1/device-integrity/findings/{findingId}/status` | Analyst | `{status, note}` (status open/expected/suppressed/resolved; note <= 500) | Updated finding | `app/Api/DeviceIntegrityEndpoints.cs:28` |
| GET | `/api/mobile-bridge/` | None | - | Mobile dashboard view | `app/Api/MobileBridgeEndpoints.cs:12` |
| POST | `/api/mobile-bridge/pairing-sessions` | Administrator | none | Session with pairingCode, expiresAt, pairingPayload `rs://pair?c=...&b=...` | `app/Api/MobileBridgeEndpoints.cs:13` |
| POST | `/api/mobile-bridge/enroll` | None (no session, no CSRF); valid pairing code | `MobileEnrollmentRequest`: pairingCode (<= 32), deviceId (<= 128), displayName, platform, manufacturer, model, osVersion, appVersion | `{ok, deviceId, deviceToken, message}`; wrong code returns 200 with ok=false | `app/Api/MobileBridgeEndpoints.cs:14` |
| POST | `/api/mobile-bridge/heartbeat` | Device token in body | `MobileHeartbeatRequest`: deviceToken, deviceId, battery, flags, ... | Device DTO with risk | `app/Api/MobileBridgeEndpoints.cs:15` |
| POST | `/api/mobile-bridge/app-inventory` | Device token in body | `{deviceToken, deviceId, observedAt, apps[]}` (<= 2000) | `{ok:true}` | `app/Api/MobileBridgeEndpoints.cs:16` |
| POST | `/api/mobile-bridge/findings` | Device token in body | `{deviceToken, deviceId, observedAt, findings[]}` (<= 500) | `{ok:true}` | `app/Api/MobileBridgeEndpoints.cs:17` |
| GET | `/api/v1/devops/summary` | None | - | C:\dev hub status | `app/Api/DevOpsEndpoints.cs:10` |
| POST | `/api/v1/devops/sync` | Administrator | `{action}`: push or pull | ActionResultDto | `app/Api/DevOpsEndpoints.cs:11` |

## 4. Route details
### 4.1 Authentication (`app/Api/AuthenticationEndpoints.cs`)
Login compares the token in constant time against the three configured tokens and refuses non-loopback callers (`app/Security/LocalSessionService.cs:24-29`; the route handler is at `:20`). A wrong token returns 401 and no session. Logout (`:49`) clears the session cookie. The session response always reports `role`; anonymous callers see `Viewer`. There is no throttle or lockout on login (R-03).

### 4.2 Response actions (`app/Api/ResponseEndpoints.cs`)
All eight routes need a session and CSRF. Administrator is required except resolve-alert and false-positive (Analyst). Every attempt, allowed or denied, is recorded in `response_actions` and `audit_log`. Dry run is the global setting `Response:DryRun`, not a request field (Partial: the option exists, the UI does not expose it). Kill-process refuses only a PID of 0 or below and the app's own PID (R-04). "quarantine-file" starts a Defender custom scan of the path; it does not move the file (Partial).

### 4.3 Agent governance (`app/Api/AgentGovernanceEndpoints.cs`)
`block-agent-egress` and `unblock-agent-egress` are aliases that call the same handlers as `block-agent` and `unblock-agent` (`:14-15`). MCP event recording classifies arguments with three regex families and returns Allow, Warn or Block; the verdict is advisory and nothing enforces it (Partial).

### 4.4 CodeGate (`app/Api/ModuleEndpoints.cs`)
Verdicts are allow, warn or block; empty inline content or a path that does not exist returns not-evaluated (`CodeGate/CodeGateModule.cs:92-100,140-162`). Limits: 500 files, 1,000,000 bytes per file. Risk 80 or more blocks; 30 or more warns. Importing an offline bundle (Administrator) activates its rules; the SHA-256 check is optional and the bundle `signature` is stored but not verified (R-05).

### 4.5 Mobile bridge (`app/Api/MobileBridgeEndpoints.cs`)
Pairing: an Administrator creates a session (6-digit code, 10 minutes, stored as a SHA-256 hash). The device calls `enroll` with the code and receives a 32-byte random device token (stored hashed). Heartbeat, inventory and findings authenticate with that token inside the JSON body, not a cookie. Inventory is limited to 2000 apps and findings to 500. Enroll answers 200 with `ok=false` for a bad code. There is no attempt limit on codes (R-14). The pairing payload `rs://pair?c=<code>&b=<base>` is built from the request Host header (`:40`, R-18). `mobile_network_events` and `mobile_policy` have no writer (Partial).

### 4.6 Backup (`app/Api/BackupEndpoints.cs`)
Export builds a ZIP in memory (`Database/BackupExportService.cs:29`) holding the SQLite snapshot and a manifest with a SHA-256. Restore accepts a ZIP up to 1 GiB, validates the manifest, and replaces the database. There is no restore button in the UI. Details and risks: R-06.

### 4.7 Logs purge and settings
`POST /api/logs/purge` deletes all security events and findings, not only reviewed ones, and records the actor as `local-user` (`Database/EventRepository.cs:175-205`, R-13). `POST /api/settings/{key}` accepts three whitelisted keys; nothing reads them yet (Partial).

### 4.8 DevOps (`app/Api/DevOpsEndpoints.cs`)
`GET /api/v1/devops/summary` reports the state of the hard-coded hub folder `C:\dev`; `POST /api/v1/devops/sync` with `push` or `pull` starts `run-push-devsync.cmd` or `Pull-DevSync.ps1` there (`app/DevOps/DevHubStatusService.cs:8-72`, R-07).

## 5. Command-line switches (`app/Program.cs`)
The same executable accepts the switches below. Each runs the database migrations, performs its task and exits; none checks a token, so they rely on local file access to the host.

| Switch | Arguments | Effect |
|---|---|---|
| `--export-backup` | `<dir>` | Writes a backup ZIP to the directory |
| `--restore-backup` | `<zip>` | Restores the database from a backup ZIP |
| `--codegate-scan` | `<path> [--source <s>] [--revision <r>]` | Scans a path and stores the submission |
| `--codegate-git-push` | `--repository`, `--scan-path`, `--ref`, `--branch`, `--old`, `--new` or `--revision`, `--actor`, `--changed-files-json`, `--repository-name` | Records a git push audit (used by the git hook scripts) |
| `--import-codegate-bundle` | `<json> [--sha256 <hash>]` | Imports an offline CodeGate bundle |
| `--scheduler-status` | `[--json] [--output <file>]` | Prints scheduler state |

## 6. Outbound calls the app makes
| Target | When | Notes |
|---|---|---|
| VirusTotal, AbuseIPDB, AlienVault OTX, MISP | Threat-intel enrichment, when a provider is enabled and a key is configured | Keys are read from configuration (key names only in docs). MISP `VerifyTls=false` accepts any certificate (`app/Program.cs:152-156`, R-08); provider URLs may be http (`Config/PlatformConfiguration.cs:235-245`). Responses are cached. |
| `powershell.exe` | Telemetry collectors, response actions, Defender | `-ExecutionPolicy Bypass -EncodedCommand` with static scripts; parameters pass as `ROAMSENTINEL_PARAM_*` environment variables (`app/Infrastructure/PowerShellRunner.cs:28-30`, R-16) |
| `run-push-devsync.cmd`, `Pull-DevSync.ps1` | DevOps sync action | Only under `C:\dev` (R-07) |

No other outbound network calls were found by searching the source folders for `HttpClient`, `WebClient` and `WebRequest`; only the two named clients at `app/Program.cs:140-159` exist. To be confirmed by owner: whether the optional providers are ever enabled in production use.

## Open questions
- To be confirmed by owner: Should read routes require at least a Viewer session (Q-01)?
- To be confirmed by owner: Is the `/api/v1` versioning meant to cover all routes eventually? Today only newer routes use the prefix, so there is no compatibility promise.
- To be confirmed by owner: Should `block-agent-egress` and `unblock-agent-egress` stay as aliases?
- To be confirmed by owner: Should the CLI switches require the Administrator token or an elevated shell?

## Sources
- Code: `app/Api/*.cs`, `Dashboard/DashboardSectionEndpoints.cs`, `app/Security/*.cs`, `app/Program.cs`, `Config/PlatformConfiguration.cs`, `Response/ResponseService.cs`, `Database/BackupExportService.cs`, `Database/EventRepository.cs`.
- Existing documents absorbed: `docs/PASS8_RESPONSE_ENGINE.md`, `docs/PASS12_SECURITY_HARDENING.md`, `docs/PASS10_DASHBOARD_ARCHITECTURE.md`, root `SECURITY_MODEL.md`, `README.md`.
- Tests: `tests/RoamSentinel.Tests/EndpointContractTests.cs`, `SecurityHardeningTests.cs`.
