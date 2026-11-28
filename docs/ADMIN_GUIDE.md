# Administrator Guide — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Administrator Guide · pack item 10 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
For the person who configures and governs RoamSentinel: tokens and roles, settings, thresholds, providers, response safety, agent policy, CodeGate rules, mobile pairing, and housekeeping. Installation steps are in `INSTALLATION.md`, running the service in `OPERATIONS.md`, risks in `SECURITY.md`. Values of secrets are never written here; only key names.

## 2. Configuration sources
Sources: the default ASP.NET Core sources (`appsettings.json` in the install folder, environment variables, command line; `app/Program.cs:26-30`) and then the optional `%ProgramData%\RoamSentinel\config\appsettings.json`, which the code adds after them (`app/Program.cs:38-41`). Environment variables use a double underscore for nesting. To be confirmed by owner: which source wins when a key is set in more than one place; the code adds the ProgramData file last, which in the .NET configuration model usually makes it win, but this was not tested.

Invalid values stop startup with a message naming the key (`Config/PlatformConfiguration.cs`). Main sections:

| Section | Keys of interest |
|---|---|
| `RoamSentinel` | `BindUrl`; must be loopback (`Config/PlatformConfiguration.cs:37-42`). Default `http://127.0.0.1:5117` |
| `AccessControl` | `ViewerToken`, `AnalystToken`, `AdministratorToken` (16 to 512 chars) |
| `Response` | `OperatorToken` (Administrator fallback), `DryRun` |
| `Database` | `TelemetryPersistenceIntervalSeconds` (300), `TelemetryRetentionDays` (7), `BusyTimeoutMilliseconds` (5000), `PersistTelemetrySnapshots`, `ImportLegacyJson` |
| `StructuredLogging` | `RetentionDays` (7) |
| `Scheduler` | Intervals, `EnableScheduledQuickScan`, `EnableScheduledFullScan` (both false), `RetentionCheckIntervalHours` (24), `WeeklyReviewIntervalDays` (7) |
| `ThreatIntel` | Per provider `Enabled`, `ApiKey` (names only), cache and age limits; MISP `VerifyTls` |

## 3. Manage tokens and roles
1. Create three different random tokens of at least 16 characters, one per role. Do not reuse the Administrator token for daily reading.
2. Provide them through configuration appropriate for the service account (see R-02 in `SECURITY.md`; user-scope variables do not reach a service).
3. Restart the service; existing sessions end.
4. To rotate, change the value and restart. There is no token management screen.
Without a token for a role, that role cannot sign in. Most reads stay open to everyone on the host (R-01).

## 4. Response safety
- Set `Response:DryRun` to true to test actions without executing them; each action returns an explanatory result and is still recorded.
- Privileged actions need the Administrator role and an elevated process. Run the service elevated only if you accept that these actions then run with that power.
- Every action, including denied ones, is in Response History and the audit log (`response_actions`, `audit_log`).
- Kill process has no protected list; train operators accordingly (R-04).

## 5. Detection rules
Fourteen rules are seeded; twelve have evaluators. An Administrator can enable or disable a rule with `POST /api/detection/rules/{ruleId}/enabled`; no dashboard control calls this route (`public/app.js` has no reference to it). RS-NET-001 is a disabled legacy rule and RS-AGENT-MCP-001 is never evaluated by the engine (the MCP service raises its alerts directly). Scores are the weight sum capped at 100.

## 6. AI agent governance
- The catalogue lists 15 known agents. Authorize an agent to mark its path trusted; block it to add firewall rules for its path.
- "Block unapproved apps" calls enforce-agent-policy for all unauthorized agents.
- MCP governance is advisory (Allow, Warn, Block) and enforces nothing.

## 7. CodeGate
- Scan limits: 500 files, 1,000,000 bytes per file; risk 80 or more blocks and 30 or more warns.
- Offline rule bundles: import with `RoamSentinel.exe --import-codegate-bundle <json> --sha256 <hash>` or the API. Imported rules become active. Always supply the hash; the bundle signature is not checked (R-05).
- Git hooks: `scripts\Install-CodeGateGitHook.ps1`, `Approve-CodeGateGitHookPolicy.ps1`, `Test-CodeGateGitHookPolicy.ps1`, `Invoke-RoamSentinelCodeGateGitHook.ps1`. The hook records pushes with `--codegate-git-push`.

## 8. Companion devices (MobileBridge)
Create a pairing code in Companion Devices ("Create pairing code"); it lasts 10 minutes and has 6 digits. Scripts `Register-RoamSentinelMobileDevice.ps1` and `Submit-RoamSentinelMobileHeartbeat.ps1` exercise the bridge from a PC. There is no attempt limit on codes, so create codes only when a device is ready and only on a trusted network (R-14). The payload uses the host name in the request (R-18).

## 9. Threat-intelligence providers
Enable a provider and set its key through configuration. Use https URLs and keep MISP TLS verification on (R-08). Lookups send the indicator (address, domain or hash) to the provider.

## 10. Backup, restore and retention
See `OPERATIONS.md` sections 5 and 6. Restore only with the service stopped, from a backup you created. The three whitelisted `/api/settings` keys can be changed but nothing reads them yet (Partial).

## 11. Release and evidence scripts
`Publish-RoamSentinel.ps1`, `Test-PublishOutput.ps1`, `Invoke-RoamSentinelReleaseGate.ps1`, `Invoke-RoamSentinelStagingGate.ps1`, `Invoke-OfflineVmReleaseRehearsal.ps1`, `Test-OfflineVmReadiness.ps1`, `Invoke-RoamSentinelEvidenceExport.ps1`. See `TEST_PLAN.md` and `INSTALLATION.md`.

## Open questions
- To be confirmed by owner: Who holds the Administrator token and how is it rotated?
- To be confirmed by owner: Is the DevOps workspace (hard-coded `C:\dev`) to be used by administrators (Q-03)?
- To be confirmed by owner: Which configuration source wins when a key is set twice (see section 2)?

## Sources
- Code: `appsettings.json`, `Config/PlatformConfiguration.cs`, `Config/PlatformOptions.cs`, `Detection/DetectionEngine.cs`, `app/Api/*.cs`, `CodeGate/*.cs`, `MobileBridge/MobileBridgeService.cs`, `scripts/*.ps1`.
- Existing documents absorbed: root `ADMIN_GUIDE.md`, `INSTALL.md`, `docs/DETECTION_ENGINE.md`, `docs/THREAT_INTELLIGENCE.md`, `docs/PERSONAL_PROTECTION_AND_STAGING_GATE.md`.
