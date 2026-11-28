# Security Guide — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Security Guide and Risk Register · pack item 8 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
This document states the security model of RoamSentinel as the code implements it, and the risks found in this review. It replaces the claims in the root `SECURITY_MODEL.md` where they differ (section 9). Findings come from reading the source; nothing was exploited or run. Uncertain items are marked "Uncertain".

RoamSentinel is itself a security tool that holds sensitive evidence (process command lines, network connections, device inventories, audit trails) and can act on the host (firewall, process kill, Defender scans). Its own attack surface matters more than most apps.

## 2. Trust boundaries
| Boundary | What crosses it | Control |
|---|---|---|
| Browser or console to API | All `/api/*` calls | Loopback bind only; the config loader rejects other addresses (`Config/PlatformConfiguration.cs:37-42`) |
| Session | Cookie `RoamSentinel.Session` | HttpOnly, SameSite=Strict, Secure=false (`app/Security/LocalSessionService.cs:49-51`); 30 min, in memory |
| State-changing request | POST | Session role plus header `X-RoamSentinel-CSRF`, except login and four mobile ingest routes (`app/Security/ApiSecurityMiddleware.cs:53-60`) |
| Mobile device to bridge | Device token in the JSON body | Token is 32 random bytes, stored hashed |
| App to host | PowerShell, firewall, Defender | Role plus Windows elevation; static scripts |
| App to internet | Optional threat-intel lookups | Off unless configured |

## 3. Roles and permissions
Ranks: Viewer, Analyst, Administrator. An anonymous caller has Viewer rank (`app/Api/AuthenticationEndpoints.cs:11`).

| Capability | Anonymous | Viewer | Analyst | Administrator |
|---|---|---|---|---|
| Any other `GET /api/*` read (60 of 65 routes, including logs, audit, DevOps summary) | Yes | Yes | Yes | Yes |
| CodeGate detail routes and CSV reports (`GET`) | No | No | Yes | Yes |
| Resolve alert, mark false positive | No | No | Yes | Yes |
| Threat-intel enrich, add or remove local IOC | No | No | Yes | Yes |
| CodeGate scan, scan-path, git-push audit | No | No | Yes | Yes |
| Record MCP tool event; change Device Integrity finding status | No | No | Yes | Yes |
| Scan, block or unblock IP, kill process, quarantine, disable startup | No | No | No | Yes (plus elevation) |
| Authorize, block or unblock an agent; enforce agent policy | No | No | No | Yes |
| Toggle rule, change settings, purge logs, backup export or restore | No | No | No | Yes |
| Import CodeGate bundle, create pairing session, DevOps sync | No | No | No | Yes |
| Mobile enroll, heartbeat, inventory, findings | Code or device token only | | | |

Sources: `app/Api/*Endpoints.cs` role checks (`EndpointSecurity.RequireRole` and `ResponseEndpointAuthorization.Require`).

## 4. Authentication
- Tokens come from `AccessControl:ViewerToken`, `AnalystToken`, `AdministratorToken`, and `Response:OperatorToken` (Administrator fallback). Length 16 to 512 (`Config/PlatformConfiguration.cs`). With no token configured, login is refused.
- Comparison is a fixed-time byte comparison after a length check (`app/Security/LocalSessionService.cs:188-201`); login works from loopback only (`app/Security/LocalSessionService.cs:24-29`). Failed and successful logins are audited (TC-083).
- Sessions are lost on restart. Logout clears the cookie.
- There is no password hashing because tokens are shared secrets stored in configuration (R-15).

## 5. Data protection
| Data | Where | Protection |
|---|---|---|
| Tokens and API keys | Environment variables or `appsettings.json` | Plaintext. `DpapiSecretStore` exists (`Core/DpapiSecretStore.cs`, tested by TC-081) but nothing uses it (R-15) |
| Pairing codes, device tokens | `mobile_*` tables | SHA-256 hashes |
| CodeGate secret findings | `codegate_*` tables | Evidence redacted (TC-047) |
| Database | `%ProgramData%\RoamSentinel\data\roamsentinel.db` | No encryption; no ACL change by the installer (R-19) |
| Backups | ZIP with manifest | No encryption; hash stored inside the same ZIP (R-06) |
| Logs | JSON files in `logs\` | No rotation (R-17); logs must not hold secrets, but this was not audited |

## 6. Response actions and host impact
All privileged actions require the Administrator role, Windows elevation, validated input, and are recorded (also when denied) in `response_actions` and `audit_log`. `Response:DryRun` turns them into no-ops (TC-068). Known gaps: R-04 (kill), R-16 (PowerShell policy bypass), and "quarantine" is only a Defender custom scan.

## 7. Web hardening
- Headers: CSP `default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'`, no-store for `/api` (`app/Security/SecurityHeadersMiddleware.cs:7-25`).
- `AllowedHosts` is `*` (`appsettings.json:135`).
- Front end builds HTML with template strings and an `escapeHtml` helper in `public/app.js` (R-20).

## 8. Risk register
Severity is the reviewer's judgement from the code, not a scored model. Status Open unless stated.

| ID | Risk | Severity | Evidence | Suggested direction (owner decides) |
|---|---|---|---|---|
| R-01 | 60 of the 65 GET routes need no session, including audit log, security events, process list and DevOps summary. A contract test asserts 12 of them answer 200 anonymously (TC-066) | High | `app/Api/LegacyReadEndpoints.cs:12-43`, `Dashboard/DashboardSectionEndpoints.cs:11-24`, `app/Api/DevOpsEndpoints.cs:10` | Require a Viewer session for reads (Q-01) |
| R-02 | Installer provisions no tokens and no service account; the helper stores a user-scope variable the service cannot read | High | `scripts/Install-RoamSentinelService.ps1:88-98` (service created and started with no tokens), `scripts/Initialize-ResponseAuthorization.ps1:4-10` | Define service account and machine-scope or file-based secrets (Q-02) |
| R-03 | No login throttle or lockout; session cookie has `Secure=false` (acceptable on http loopback) | Medium | `app/Security/LocalSessionService.cs:51`, `app/Api/AuthenticationEndpoints.cs:20` | Add attempt limit with audit |
| R-04 | Kill process refuses only PID 0 or below and its own PID; the security model claims essential processes are protected | Medium | `Response/ResponseService.cs:288,304` | Add a protected list or fix the claim |
| R-05 | CodeGate bundle `verified` is always stored as true and the `signature` is stored but never checked; SHA-256 check is optional | Medium | `CodeGate/CodeGateBundleService.cs:50,101-102` | Verify a signature or rename the field |
| R-06 | Backup hash is inside the same ZIP (corruption check, not tamper proof); restore copies a safety copy and moves the validated file over the database path but does not delete `-wal` and `-shm` files (effect on a live WAL database not tested); export is built in memory; restore reads a declared size up to 1 GiB. A pre-restore safety copy is kept | Medium | `Database/BackupExportService.cs:29,122-125,189-195` | Sign or encrypt backups; clear WAL files |
| R-07 | DevOps feature is hard-coded to `C:\dev`, can start sync scripts, and its summary is unauthenticated | Medium | `app/DevOps/DevHubStatusService.cs:8-72`, `app/Api/DevOpsEndpoints.cs:10-11` | Decide if it belongs in a security product (Q-03) |
| R-08 | MISP `VerifyTls=false` accepts any certificate; provider URLs may be plain http | Medium | `app/Program.cs:152-156`, `Config/PlatformConfiguration.cs:235-245` | Require https; remove the bypass or confine it |
| R-09 | Detection relies on an 8 s on-demand snapshot and a 300 s scheduler; short-lived behaviour is missed | Medium | `app/SecuritySnapshotService.cs:164-169` | Document limits; consider event sensors (Planned) |
| R-10 | `Program.cs` registers every service and migration by hand | Low | `app/Program.cs:77-184` | Registration test or convention |
| R-11 | Module registry shows capabilities that are not built (Insider Risk, ransomware indicators, mobile policy) | Low | `InsiderRisk/InsiderRiskModule.cs:11-19`, `DeviceShield/DeviceShieldModule.cs:11-20` | Relabel as Planned (Q-05) |
| R-12 | A 209 MB legacy database sits in the source tree `data\` (git-ignored) | Low | `data/`, `.gitignore` | Move or delete after owner review |
| R-13 | "Purge reviewed alerts" deletes all events and findings; actor recorded as `local-user` | Medium | `Database/EventRepository.cs:175-205` | Limit to reviewed rows; record the session role |
| R-14 | Pairing code has 6 digits, 10 minutes, and no attempt limit; enroll needs no session | Medium | `MobileBridge/MobileBridgeService.cs:206-212`, `app/Security/ApiSecurityMiddleware.cs:53-60` | Limit attempts per session |
| R-15 | Tokens and API keys sit in plaintext config or environment; DPAPI store unused | Medium | `Core/DpapiSecretStore.cs:13,16` | Wire the store or remove it (Q-04) |
| R-16 | PowerShell is run with `-ExecutionPolicy Bypass -EncodedCommand` | Low | `app/Infrastructure/PowerShellRunner.cs:28-30`, `Response/ResponseService.cs:58` | Acceptable for static scripts; document |
| R-17 | Log files do not rotate (age check at start only); `audit_log` and `response_actions` grow without bound | Low | `Logs/StructuredLogService.cs:120-138` | Add size rotation and history retention |
| R-18 | Uncertain: `AllowedHosts` is `*` while reads are open, so a DNS-rebinding page might read data; the pairing payload uses the request Host header | Medium | `appsettings.json:135`, `app/Api/MobileBridgeEndpoints.cs:40` | Validate Host against loopback names |
| R-19 | Uncertain: no `Set-Acl` or `icacls` anywhere, so ProgramData uses inherited permissions | Medium | `scripts/` (searched, none found) | Restrict to SYSTEM and administrators |
| R-20 | Uncertain: `public/app.js` builds HTML with `innerHTML` templates and relies on `escapeHtml`; not fully audited | Medium | `public/app.js` | Audit all template sites |
| R-21 | CSP allows `style-src 'unsafe-inline'` | Low | `app/Security/SecurityHeadersMiddleware.cs:18` | Remove inline styles if feasible |

## 9. Claims in older documents that failed verification
| Claim | Source | Finding |
|---|---|---|
| Kill protects essential Windows process names | `SECURITY_MODEL.md` | Not implemented (R-04) |
| Authenticated loopback API | `SECURITY_MODEL.md`, `README.md` | Writes yes; most reads no (R-01) |
| DPAPI secret storage | `INSTALL.md`, `SECURITY_MODEL.md` | Code exists but is unused (R-15) |
| Imported CodeGate rules are not activated | `README.md` | They are activated (TC-051) |
| Purge removes reviewed alerts | UI text | Removes all (R-13) |
| Tokens as user environment variables work for the service | `INSTALL.md` | A service does not see them (R-02) |

## 10. Reporting and handling
No security contact or disclosure process was found. To be confirmed by owner: who receives vulnerability reports and how fixes are tracked.

## 11. Baseline status
Added 2026-11-27 from the code review in `CODE_REVIEW_2026-11-27.md` (read-only; nothing was run). Labels: Implemented, Partial, Planned, N/A.

| Area | Status | What the code does and what is missing | Evidence |
|---|---|---|---|
| Transport and headers | Partial | Serves HTTP only, on loopback (start-up fails for any other bind address). No TLS and no HSTS, which is consistent with a loopback-only service (N/A for HSTS). Headers set: nosniff, X-Frame-Options DENY, Referrer-Policy, Permissions-Policy, CSP (`style-src 'unsafe-inline'`). Not set: COOP, CORP. `AllowedHosts` is `*` and the Host header is not validated (R-18). Mobile bridge pairing assumes a phone can reach the service, which a loopback bind does not allow (R-24) | `Config/PlatformConfiguration.cs:37-42`, `app/Security/SecurityHeadersMiddleware.cs:11-24`, `appsettings.json:3,135`, `app/Api/MobileBridgeEndpoints.cs:40-44` |
| Sessions and tokens | Partial | 32-byte random session id and CSRF token, HttpOnly, SameSite=Strict, 30 minutes absolute, in memory. `Secure=false`; no rotation, idle timeout or sweep of expired entries (R-26) | `app/Security/LocalSessionService.cs:38-55,78-82,185-186`, `Config/PlatformOptions.cs:94` |
| Authentication | Partial | Static shared tokens per role, fixed-time comparison, login from loopback only, audited. No attempt limit (R-03); no per-person identity (R-22); a fresh install has no tokens (R-02) | `app/Security/LocalSessionService.cs:24-36,115-139,188-201`, `app/Api/AuthenticationEndpoints.cs:20-47` |
| Authorisation | Partial | Role rank check on writes and sensitive reads; CSRF on all `/api` writes except login and four mobile routes. 60 of 65 GET routes need no session (R-01); mobile ingest uses device tokens in the body | `app/Security/EndpointSecurity.cs:7-18`, `app/Security/ApiSecurityMiddleware.cs:15-60`, `app/Api/LegacyReadEndpoints.cs:12-43` |
| Input and output validation | Partial | Length and format helpers, parameterised SQL everywhere reviewed, PowerShell values passed as environment variables, `escapeHtml` in the front end. Gaps: CodeGate `scan-path` takes any path (R-23); backup restore copy not byte-capped (R-25); 59 `innerHTML` sites not fully audited (R-20) | `app/Security/InputValidator.cs:7-29`, `Database/AgentRegistryRepository.cs:289`, `app/Infrastructure/PowerShellRunner.cs:32-37`, `app/Api/ModuleEndpoints.cs:109-137`, `public/app.js:2246` |
| Secrets and configuration | Partial | Token and key fields are empty in the shipped config; names-only `.env.example`; start-up validates token length (16 to 512). Values are plaintext in environment or config; the DPAPI store is registered but unused (R-15); the helper script puts a token on the clipboard (R-27) | `appsettings.json:53,69-71,87-104`, `Config/PlatformConfiguration.cs:108-112`, `app/Program.cs:76`, `scripts/Initialize-ResponseAuthorization.ps1:6-12` |
| Logging and audit | Partial | Structured JSON logs and `audit_log` for logins, response actions (also when denied), backup and restore. Audit actor is a role name (R-22); no log rotation (R-17); no redaction helper (R-29); `/api/logs` and `/api/audit` are anonymous (R-01) | `app/Security/LocalSessionService.cs:141-168`, `app/Api/ResponseEndpointAuthorization.cs:17-37`, `Logs/StructuredLogService.cs:100-138` |
| Updates | Planned | No self-update or update check in code. The installer copies a local publish folder and does not verify a hash or signature (R-32). Defender signature refresh before a deep scan is Implemented | `scripts/Install-RoamSentinelService.ps1:38,75`, `Response/ResponseService.cs:54` |

## Open questions
- To be confirmed by owner: Should reads be authenticated (Q-01)? This is the largest risk.
- To be confirmed by owner: Service account and secret provisioning (Q-02).
- To be confirmed by owner: Is DevOps sync acceptable in this product (Q-03)?
- To be confirmed by owner: Wire or remove DPAPI (Q-04).
- To be confirmed by owner: Security contact and disclosure path.
- To be confirmed by owner: Mobile bridge reachability (Q-06), operator accountability (Q-07), release verification (Q-08) and CodeGate scan roots (Q-09); see `CODE_REVIEW_2026-11-27.md`.

## Sources
- Code: `app/Security/*.cs`, `app/Api/*.cs`, `Response/ResponseService.cs`, `CodeGate/CodeGateBundleService.cs`, `Database/BackupExportService.cs`, `Database/EventRepository.cs`, `MobileBridge/MobileBridgeService.cs`, `Core/DpapiSecretStore.cs`, `app/Infrastructure/PowerShellRunner.cs`, `app/DevOps/DevHubStatusService.cs`, `Logs/StructuredLogService.cs`, `Config/PlatformConfiguration.cs`, `appsettings.json`, `scripts/*.ps1`.
- Tests: `tests/RoamSentinel.Tests/SecurityHardeningTests.cs`, `EndpointContractTests.cs`.
- Review: `docs/CODE_REVIEW_2026-11-27.md` (new risks R-22 to R-35 are listed there and not yet merged into section 8).
- Existing documents absorbed: root `SECURITY_MODEL.md`, `docs/PASS12_SECURITY_HARDENING.md`, `docs/PASS8_RESPONSE_ENGINE.md`.
