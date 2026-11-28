# Architecture and Design — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Architecture and Design · pack item 2 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Overview and context
RoamSentinel is a single-host Windows application. One process, `RoamSentinel.exe` (ASP.NET Core on Kestrel, `Microsoft.NET.Sdk.Web`, `net10.0-windows`), is registered as the Windows Service `RoamSentinel` (`app/Program.cs:31-34`). It serves the static dashboard from `public/`, exposes a JSON API on `http://127.0.0.1:5117` (loopback only, enforced at `Config/PlatformConfiguration.cs:37-42`), runs two hosted background services, and keeps all state in one SQLite file. A second executable, `RoamSentinel.Console.exe`, is a WPF window that embeds the same dashboard through WebView2 (`Console/MainWindow.xaml.cs:20-50`). The same `RoamSentinel.exe` also acts as a command-line tool when started with `--export-backup`, `--restore-backup`, `--codegate-scan`, `--codegate-git-push`, `--import-codegate-bundle` or `--scheduler-status` (`app/Program.cs:192-371`); these modes run migrations, perform the task and exit without starting the web server.

```
Browser / RS Console (WebView2)
        |  http://127.0.0.1:5117  (cookie session + CSRF header on writes)
        v
Kestrel -> StructuredRequestMiddleware -> SecurityHeadersMiddleware -> ApiSecurityMiddleware
        -> static files (public/)  |  minimal-API endpoints (app/Api, Dashboard)
                     |                              |
        SecuritySnapshotService            ResponseService / services
          |      |       |                      |
     Telemetry  AgentGov  Detection        PowerShell, Firewall, Defender, Process
          \________|_______/                    |
                   v                            v
            SQLite repositories  <-----  audit_log, response_actions
                   |
      %ProgramData%\RoamSentinel\data\roamsentinel.db
Hosted services: ProtectionSchedulerService, DeviceIntegrityMonitorService
Outside the process: Git hooks and PowerShell scripts call RoamSentinel.exe CLI switches.
```

External actors: the local operator (browser or RS Console), a Windows host (PowerShell, CIM, registry, Defender, Firewall), optional threat-intelligence HTTPS providers, Git repositories on the same VM (hooks), companion mobile clients over loopback HTTP, and the C:\dev hub scripts (DevHub feature).

## 2. Components and layout
The solution (`RoamSentinel.slnx`) holds three projects: the main web project (all top-level folders below), `Console/RoamSentinel.Console.csproj` (WPF shell, WebView2 1.0.3537.50) and `tests/RoamSentinel.Tests`. Namespaces follow the folders. `Console` and `tests` are excluded from the main compile (`RoamSentinel.csproj:24-28`).

| Component | Location | Responsibility |
|---|---|---|
| Composition root | `app/Program.cs` | Dependency registration, middleware order, CLI switches, endpoint mapping |
| API endpoints | `app/Api/*.cs` (14 files) | Route handlers, role checks, request validation |
| HTTP security | `app/Security/` | Session service, CSRF/auth middleware, security headers, request logging, input validator, elevation check |
| Snapshot service | `app/SecuritySnapshotService.cs` | Orchestrates collect, persist, govern, detect, alert, ATT&CK persistence; 8 s cache |
| Query service | `app/Queries/DashboardQueryService.cs` | Read models for `/api/dashboard/*` |
| Module experience | `app/Modules/ModuleExperienceService.cs` | Workspace/view manifest for the console |
| PowerShell host | `app/Infrastructure/PowerShellRunner.cs` | Runs static scripts with environment-variable parameters |
| DevHub status | `app/DevOps/DevHubStatusService.cs` | Reads `C:\dev` registry/ledger files, triggers sync scripts |
| Dashboard | `Dashboard/DashboardSectionEndpoints.cs` | Fourteen read-only section routes |
| Core | `Core/` | Records (`Models.cs`), interfaces (`Contracts.cs`), runtime paths, DPAPI store, product info |
| Config | `Config/` | Option classes, validation, policy catalogue |
| Telemetry | `Telemetry/` | Process, startup, agent-install collectors; PowerShell-based network, task, service, Defender, Firewall; Device Integrity inventory and monitor |
| Detection | `Detection/DetectionEngine.cs` | Rule evaluation, weighted scoring, alert projection |
| Response | `Response/ResponseService.cs` | Defender, Firewall, process, startup and file actions with evidence |
| ThreatIntel | `ThreatIntel/` | IOC normalisation, cache, four provider adapters |
| AgentGovernance | `AgentGovernance/` | Agent identity, trust policy, risk, MCP tool-call assessment |
| DeviceShield | `DeviceShield/` | Module registrations, scheduler (hosted service), personal-protection profile |
| CodeGate | `CodeGate/` | Scan engine, Git push audit, offline bundle import |
| MobileBridge | `MobileBridge/` | Pairing, enrolment, device-token ingestion |
| AppActivity, MalwareGuard, InsiderRisk | same-named folders | App usage review, Defender history and file hashing, summary risk signal |
| Database | `Database/` | Connection factory, 18 migrations (in `Migrations/`), 31 source files for repositories, backup and legacy import |
| Logs | `Logs/` | Structured log writer, event log service |
| Dashboard UI | `public/index.html`, `app.js`, `styles.css` | Static front end (no build step) |
| Scripts | `scripts/` | Publish, install, hooks, evidence export, readiness and gates |
| Tests | `tests/RoamSentinel.Tests/` | xUnit, 13 files |

Note that `Logs/` also appears as an output folder of log files under the app root at runtime; it is git-ignored (`.gitignore`).

## 3. Data flow
Dashboard read path:
1. The browser polls `/api/dashboard/*` (default 8000 ms, `Dashboard:RefreshIntervalMilliseconds`).
2. `DashboardQueryService` calls `ISecuritySnapshotService.CollectAsync` (`app/SecuritySnapshotService.cs:19-45`).
3. If the cached snapshot is older than `Telemetry:CollectionIntervalSeconds`, six collectors run in parallel (connections, process metadata, scheduled tasks, services, Defender, Firewall), then processes, startup entries, agents and suspicious paths are derived (`:47-116`).
4. The raw snapshot is persisted (throttled) (`:128`), `AgentGovernanceService.Observe` records agent observations (`:129`), `DetectionEngine.Evaluate` scores findings (`:132-134`), alerts are recorded (`:135`), ATT&CK findings persisted (`:136`), and per-entity DTOs are assessed for the UI (`:137-153`).

Background paths:
- `ProtectionSchedulerService` loops every `Scheduler:LoopIntervalSeconds` (30 s) and runs due tasks, including `telemetry-snapshot`, which calls `CollectAsync` (`DeviceShield/ProtectionSchedulerService.cs:16-30,100-140`).
- `DeviceIntegrityMonitorService` collects the Device Integrity inventory every 300 s and stores baseline changes and findings (`Telemetry/DeviceIntegrityMonitorService.cs:13-56`).

Write path (response):
1. `POST /api/actions/*` passes `ApiSecurityMiddleware` (session + CSRF).
2. The handler validates input (`InputValidator`) and calls `ResponseEndpointAuthorization.Require` (role check, denied attempts logged).
3. `ResponseService` checks `Response:DryRun`, Windows elevation, runs the action through `PowerShellRunner` or .NET APIs, then records `response_actions` with before/after JSON and an event-log entry.

Code-intake path: Git hook script -> `RoamSentinel.exe --codegate-git-push` -> `CodeGateService.RecordGitPush` -> `ScanPath` -> `codegate_submissions`, `codegate_findings`, `codegate_git_pushes`; exit status decides whether the hook rejects the push (`scripts/Invoke-RoamSentinelCodeGateGitHook.ps1`).

Mobile path: operator creates a pairing code, device calls `/api/mobile-bridge/enroll` with the code, then sends heartbeat/inventory/findings with its device token; these four routes bypass the browser session (`app/Security/ApiSecurityMiddleware.cs:53-60`).

## 4. Key decisions
| Decision | Reason | Date |
|---|---|---|
| Loopback-only HTTP, startup fails on any other bind address | Local administration surface, not a remote console (`SECURITY_MODEL.md`, RSAS-v1.0 §6.4 (archived)) | To be confirmed by owner |
| SQLite with versioned migrations and one audit row per write in the same transaction | Local-first, transactional, testable (`docs/DATABASE.md` prior text, verified at `Database/Migrations/DatabaseMigrationRunner.cs:23-42`) | 2026-07 (migration ids) |
| Detection rules live in the database; evaluators are switch cases by rule id | Rules can be toggled without redeploy; logic stays in code (`Detection/DetectionEngine.cs:142-171`) | 2026-07-04 (migration 2026070403) |
| Telemetry collected through PowerShell/CIM with static scripts and parameters in environment variables | Avoids shell-string injection (`app/Infrastructure/PowerShellRunner.cs:26-37`); trade-off is process start cost per collector | 2026-07 |
| Runtime state moved to `%ProgramData%\RoamSentinel` | Keep binaries read-only and state separate (`Core/RuntimePathService.cs`) | v0.20 (root `ROADMAP.md`) |
| One service, one shared dashboard; modules isolated by contract only | Status string `single-runtime-isolated-contract` (`app/Modules/ModuleExperienceService.cs:185`) | To be confirmed by owner |
| Static, framework-free front end served from `public/` (`WebRootPath = "public"`) | No build chain (`app/Program.cs:26-30`) | 2026-07 |
| MCP verdicts and CodeGate hook decisions are advisory/audit records, enforcement is left to the caller | See `AgentGovernance/McpGovernanceService.cs:83-94` | To be confirmed by owner |

## 5. External integrations and dependencies
| Name | Purpose | Where used | Status |
|---|---|---|---|
| Windows PowerShell (`powershell.exe`; no version is pinned in the code) | Telemetry cmdlets, Firewall, Defender | `app/Infrastructure/PowerShellRunner.cs:14-31` | Implemented |
| Microsoft Defender cmdlets | Status, scans, threat history | `Telemetry/WindowsTelemetryService.cs:116-155`; `Response/ResponseService.cs:25-88`; `MalwareGuard/MalwareGuardService.cs:19-26` | Implemented |
| Windows Firewall cmdlets | IP and agent blocking | `Response/ResponseService.cs:89-267,512-611` | Implemented |
| SQLite (Microsoft.Data.Sqlite 10.0.9, SQLitePCLRaw 3.0.3) | Persistence | `RoamSentinel.csproj:43,45`; `Database/SqliteConnectionFactory.cs` | Implemented |
| Windows Service hosting 10.0.0, ProtectedData 10.0.0 | Service lifetime, DPAPI | `RoamSentinel.csproj:44,46`; `Core/DpapiSecretStore.cs` | Implemented (DPAPI store unused, see FR-CFG-005) |
| VirusTotal, AbuseIPDB, AlienVault OTX, MISP (HTTPS) | Indicator enrichment | `ThreatIntel/*Provider.cs`; `app/Program.cs:140-159,175-178` | Implemented (disabled by default) |
| WebView2 runtime / Microsoft.Web.WebView2 1.0.3537.50 | RS Console shell | `Console/RoamSentinel.Console.csproj`; `Console/MainWindow.xaml.cs` | Implemented |
| Git (server-side hooks) | CodeGate push traceability | `scripts/git-hooks/`, `scripts/Install-CodeGateGitHook.ps1` | Implemented |
| C:\dev hub (`registry\hub.json`, `sync\`, `ledger\`, `reports\`) | DevOps workspace | `app/DevOps/DevHubStatusService.cs:8-15,36-72` | Implemented |
| Mobile companion app | Heartbeat, inventory, findings | `app/Api/MobileBridgeEndpoints.cs` | Planned (no client in repository) |
| WiX/MSIX installer, code signing | Distribution | INSTALLER_READINESS (archived) | Planned |

## 6. Risks and technical debt
| ID | Risk | Where | Effect |
|---|---|---|---|
| R-01 | 60 of the 65 `GET /api/*` routes (logs, audit, processes, DevHub summary) need no session; five CodeGate detail and CSV reads need Analyst | `app/Api/LegacyReadEndpoints.cs:12-43`, `Dashboard/DashboardSectionEndpoints.cs:11-24`, `app/Api/DevOpsEndpoints.cs:10` | Any local process can read security evidence |
| R-02 | Service installer does not provision tokens; the helper script stores a token at user scope | `scripts/Install-RoamSentinelService.ps1:56-119` (the service is started at `:98` with no tokens), `scripts/Initialize-ResponseAuthorization.ps1:4-10` | A service running as another account may start with login disabled |
| R-04 | Process kill has no protected-process list although the security model says it does | `Response/ResponseService.cs:288,304` | An Administrator can stop critical system processes |
| R-09 | Detection depends on the 8 s on-demand snapshot and a 300 s scheduler loop; no event-driven sensors | `app/SecuritySnapshotService.cs:164-169` | Short-lived behaviour is missed |
| R-10 | `Program.cs` still registers every migration and service by hand; repositories are separate files with no shared base | `app/Program.cs:77-184` | Easy to forget registration of a new migration |
| R-11 | Module registry advertises capabilities that are not built | `InsiderRisk/InsiderRiskModule.cs:11-19`, `DeviceShield/DeviceShieldModule.cs:11-20` | Misleading status "active" |
| R-12 | Repository `data/` holds a 209 MB legacy database and legacy JSON next to the source (git-ignored) | `data/` (size observed 2026-11-17), `.gitignore` | Mutable data inside the source tree; confusion with `%ProgramData%` |
Full security risk detail is in `SECURITY.md`.

## Open questions
- To be confirmed by owner: Dates and authors of the key decisions in section 4 (only migration ids carry dates in the repository).
- To be confirmed by owner: Is the module "isolated contract" model intended to become separately deployable binaries?
- To be confirmed by owner: Should the legacy `data/` folder in the app root be removed or moved to `D:\` storage?

## Sources
- Code: `app/Program.cs`, `app/SecuritySnapshotService.cs`, `app/Security/*.cs`, `app/Api/*.cs`, `app/Infrastructure/PowerShellRunner.cs`, `Config/PlatformConfiguration.cs`, `Core/*.cs`, `Detection/DetectionEngine.cs`, `Response/ResponseService.cs`, `DeviceShield/ProtectionSchedulerService.cs`, `Telemetry/*.cs`, `Console/*`, `RoamSentinel.csproj`, `RoamSentinel.slnx`.
- Existing documents absorbed: root `ARCHITECTURE.md` (system context, module boundary table, data-flow steps, HTTP surface; its "ten dashboard sections" and "native WPF with Windows controls" statements are stale), `docs/MODULAR_ARCHITECTURE.md`, `docs/MODULE_EXPERIENCE_ARCHITECTURE.md`, `docs/TELEMETRY_ENGINE.md`, `docs/DETECTION_ENGINE.md`, `docs/PASS10_DASHBOARD_ARCHITECTURE.md`, `docs/RSAS-v1.0.md` (planned items only), `docs/BROADENED_SCOPE.md`.
