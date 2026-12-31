# Operations Runbook — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Operations Runbook · pack item 7 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
Day-to-day running of RoamSentinel on its host: start and stop, health checks, scheduled work, logs, backup and restore, retention, and common problems. It describes what the code does; no step was run in this review. User tasks are in `USER_GUIDE.md`, privileged setup in `ADMIN_GUIDE.md`.

## 2. Components to keep running
| Component | How it runs | Note |
|---|---|---|
| Service `RoamSentinel` | Windows Service, delayed automatic start, restart after 5/15/60 s when it crashes | `scripts/Install-RoamSentinelService.ps1` |
| Task `RoamSentinel service start` | Runs `sc.exe start RoamSentinel` as SYSTEM 4 minutes after a restart and every 10 minutes, because Windows does not retry a start that timed out. To keep the service stopped, disable it (`Set-Service RoamSentinel -StartupType Disabled`); stopping it lasts 10 minutes at most | `scripts/Set-RoamSentinelServiceStart.ps1` |
| Scheduler | Background loop every 30 s in the service | `SRS.md` FR-SCH |
| Device Integrity monitor | Every 300 s | `SRS.md` FR-DI |
| Management Console | Optional WPF window that shows the same dashboard in WebView2 | `Console/` |

Telemetry is collected on demand when a page asks (8 s cache), and by the `telemetry-snapshot` task every 300 s. The service is not a continuous sensor.

## 3. Start, stop, health
| Task | Command |
|---|---|
| Start / stop / status | `Start-Service RoamSentinel`, `Stop-Service RoamSentinel` (the start task starts it again within 10 minutes; to keep it stopped, run `Set-Service RoamSentinel -StartupType Disabled` first and `.\scripts\Set-RoamSentinelServiceStart.ps1` afterwards), `Get-Service RoamSentinel` |
| Development run | `.\scripts\start.ps1`, `.\scripts\stop.ps1` |
| Health check | `GET http://127.0.0.1:5117/api/database/status` (no dedicated health route exists) |
| Scheduler state | `GET /api/v1/scheduler`, or `RoamSentinel.exe --scheduler-status --json` |
| Port in use | `Get-NetTCPConnection -LocalPort 5117 -State Listen`, then stop the other process |

## 4. Scheduled tasks (defaults)
| Task | Interval | Default |
|---|---|---|
| telemetry-snapshot | 300 s | On |
| app-activity | 900 s | On |
| malware-posture | 1800 s | On |
| quick-scan | 24 h | Off (`Scheduler:EnableScheduledQuickScan`) |
| full-scan | 7 d | Off (`Scheduler:EnableScheduledFullScan`) |
| weekly-review | 7 d | On |

Source: `appsettings.json:116-128`, `Config/PlatformOptions.cs:149-162`. `Scheduler:RetentionCheckIntervalHours` (24) is validated at startup (`Config/PlatformConfiguration.cs:138`) but no scheduler task or other code uses it, so it does not drive any retention check.

## 5. Backup and restore
- Export: `POST /api/backup/export` (Administrator, dashboard button "Export backup"), or `RoamSentinel.exe --export-backup <dir>`. The ZIP holds a database snapshot and a manifest with a SHA-256.
- Restore: disable the service (`Set-Service RoamSentinel -StartupType Disabled`, so the start task cannot start it halfway), stop it, then `RoamSentinel.exe --restore-backup <zip>` (the UI has no restore button; the API route exists). The restore verifies the hash and replaces the database. Then run `.\scripts\Set-RoamSentinelServiceStart.ps1` and start the service.
- Cautions (R-06): the SHA-256 sits inside the same ZIP, so it detects corruption but not deliberate tampering; the restore does not delete stale `-wal` and `-shm` files (`Database/BackupExportService.cs:189-195`); the export is built in memory (`:29`).
- Copy backups off the host; they contain process command lines and security evidence.
- The old guides tell operators to back up `data\roamsentinel.db` in the repository. The live file is under `%ProgramData%\RoamSentinel\data\`.
- `scripts\Invoke-RoamSentinelEvidenceExport.ps1` writes a manifest and deletes old export folders after `-RetentionDays` (default 30, range 1 to 3650).

## 6. Logs and retention
| Data | Where | Retention |
|---|---|---|
| Structured JSON logs | `%ProgramData%\RoamSentinel\logs\app.log`, `security.log`, `response.log`, `error.log` | Files older than `StructuredLogging:RetentionDays` (7) are deleted at service start only; no rotation, so a file can grow without limit (R-17, `Logs/StructuredLogService.cs:120-138`) |
| Telemetry tables | database | Pruned after `Database:TelemetryRetentionDays` (7) |
| `audit_log`, `response_actions`, alerts, findings | database | No pruning (R-17) |
| Legacy console logs | `roamsentinel.log`, `roamsentinel.err.log`, `pcguardian*.log` in the repository root | Development leftovers; not managed |

"Purge reviewed alerts" (`POST /api/logs/purge`) removes all security events and findings, not only reviewed ones (R-13). Export a backup first.

## 7. Routine checks
Daily: open Posture Overview; review new alerts; check Device Integrity findings.
Weekly: confirm weekly-review ran (Scheduler view); export a backup; check `logs\error.log` size.
After a Windows or app update: confirm the service is Running and the latest migration is applied.

## 8. Troubleshooting
| Symptom | Likely cause and action |
|---|---|
| Login always refused | No token configured, a token shorter than 16 characters, or the token is a user-scope variable the service cannot see (R-02). Also login works from loopback only. |
| Action says Administrator role required | Session role too low; the denial appears in Response History |
| Action fails with an elevation message | Service or console not elevated |
| Dashboard empty | Service stopped, or the 8 s telemetry call failed; check `error.log` |
| Port 5117 refused to start | Another process holds it; see section 3. A non-loopback bind is rejected by design |
| Database locked | SQLite WAL with busy timeout 5000 ms; stop duplicate instances |
| Provider results missing | Provider disabled or no key (key names only in config) |

## 9. Incident and recovery
Loss of the database: restore the latest backup (section 5). Suspected token leak: change the token values and restart the service; sessions are in memory only, so a restart signs everyone out. To be confirmed by owner: an escalation contact and the response expected if the host itself is compromised.

## Open questions
- To be confirmed by owner: Who monitors the service and where are alerts about it sent (no external alerting was found)?
- To be confirmed by owner: Wanted backup frequency and off-host location.
- To be confirmed by owner: Should logs rotate and history tables get retention (R-17)?
- To be confirmed by owner: Should a dedicated health route be added?

## Sources
- Code: `appsettings.json`, `Config/PlatformOptions.cs`, `Logs/StructuredLogService.cs`, `Database/BackupExportService.cs`, `Database/TelemetryRepository.cs`, `scripts/Install-RoamSentinelService.ps1`, `scripts/Invoke-RoamSentinelEvidenceExport.ps1`, `app/Program.cs`.
- Existing documents absorbed: root `ADMIN_GUIDE.md`, `INSTALL.md`, `docs/PASS11_LOGGING_AND_AUDIT.md`, `docs/OFFLINE_VM_RELEASE_CHECKLIST.md`.
