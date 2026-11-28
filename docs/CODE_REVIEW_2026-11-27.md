# Code Review 2026-11-27 — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Code review (security and consistency) · supplements pack item 8 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-27 |
| Status | Draft |
| Owner | To be confirmed by owner |

## 1. Scope and method
Read-only review of the source tree on 2026-11-27. No code, project, configuration or test file was changed. No .NET SDK was available, so nothing was built, restored or run, and no package vulnerability scan was possible. No secret, `.env` value or database content was read. Config files were checked only for whether secret keys are empty (they are: `appsettings.json` and `appsettings.Development.json` hold no non-empty token or API key).

This review extends `SECURITY.md` (risks R-01 to R-21, written 2026-11-17). Those items were re-checked against the code and still hold; new items continue the numbering from R-22. Severity is the reviewer's judgement.

## 2. Re-check of earlier findings
| ID | Result |
|---|---|
| R-01 | Confirmed. The write middleware guards only POST, PUT, PATCH and DELETE (`app/Security/ApiSecurityMiddleware.cs:49-51`); GET routes call no role check (`app/Api/LegacyReadEndpoints.cs:12-43`). `/api/logs`, `/api/audit`, `/api/processes`, `/api/connections` and `/api/telemetry/snapshot` are anonymous. |
| R-02 | Confirmed. The service is created with no credential and no tokens (`scripts/Install-RoamSentinelService.ps1:88-98`); the helper writes a user-scope variable (`scripts/Initialize-ResponseAuthorization.ps1:6-10`). |
| R-03 | Confirmed. No attempt counter in `LocalSessionService.Login` (`app/Security/LocalSessionService.cs:19-58`). |
| R-04 | Confirmed. Only `processId <= 0` and the own PID are refused (`Response/ResponseService.cs:304`). |
| R-08 | Confirmed. `DangerousAcceptAnyServerCertificateValidator` when `VerifyTls=false` (`app/Program.cs:152-156`); `http` base URLs are accepted (`Config/PlatformConfiguration.cs:239-240`). |
| R-14, R-15, R-16, R-18, R-21 | Confirmed unchanged. |

## 3. Positive observations (no action)
| Area | Evidence |
|---|---|
| SQL is parameterised. The only interpolated command texts build placeholder names or use constants | `Database/AgentRegistryRepository.cs:289` (placeholders `$path{n}`), `Database/DatabaseStatusRepository.cs:64` (constant table list), `Database/SqliteConnectionFactory.cs:61` (integer option) |
| Token comparison is fixed-time; session ids and CSRF tokens are 32 random bytes | `app/Security/LocalSessionService.cs:185-201` |
| Bind address must be loopback (`127.0.0.1` or `localhost`) or start-up fails | `Config/PlatformConfiguration.cs:37-42`, `appsettings.json:3` |
| PowerShell scripts are static; user values travel as environment variables, parameter names are restricted to `[A-Za-z0-9_]` | `app/Infrastructure/PowerShellRunner.cs:32-37,86-93` |
| Scan type reaches the encoded script only through a fixed switch | `Response/ResponseService.cs:43-47,54` |
| Startup-disable refuses files outside the startup folder | `Response/ResponseService.cs:823-833` |
| Unhandled errors return a generic message; the detail goes to the log | `app/Security/StructuredRequestMiddleware.cs:32-52` |
| Mobile device and pairing secrets are stored as SHA-256 hashes | `MobileBridge/MobileBridgeService.cs:221` |
| No non-empty secret in `appsettings*.json`; `artifacts/` (2.5 GB of publish output) is git-ignored and its copies of `appsettings.json` hold no non-empty token or key | `appsettings.json:53,69-71,87-104`, `.gitignore` |

## 4. Findings
Sorted by severity. "Earlier" means already in the `SECURITY.md` register.

| ID | Severity | Finding | Evidence | Proposed fix |
|---|---|---|---|---|
| R-01 (earlier) | High | Anonymous reads of audit log, logs, processes, connections, raw telemetry and the DevOps summary. A local malicious or low-privilege process can read everything without a token. | `app/Api/LegacyReadEndpoints.cs:12-43`, `app/Security/ApiSecurityMiddleware.cs:15-20` | Add a read gate: in `ApiSecurityMiddleware` require a Viewer session for every `/api/*` GET except `/api/auth/session` and static files; update TC-066. Owner decision Q-01. |
| R-02 (earlier) | High | A fresh install starts the service with no token, so login is refused and the console shows nothing privileged. The service account is the platform default (To be confirmed by owner: which account; `New-Service` without a credential normally means LocalSystem, not proven by the repository). | `scripts/Install-RoamSentinelService.ps1:88-98`, `scripts/Initialize-ResponseAuthorization.ps1:6-10` | Installer writes tokens to a machine-protected file or machine-scope variable readable only by the service account and administrators. Owner decision Q-02. |
| R-22 | Medium | Audit trail has no individual accountability. All holders of a role share one token, and the actor written to `audit_log` and `response_actions` is the role name ("Administrator"), or "local-user" or "anonymous" when no session exists. | `app/Api/ResponseEndpointAuthorization.cs:33`, `app/Security/LocalSessionService.cs:93-99`, `app/Api/MobileBridgeEndpoints.cs:38`, `app/Api/ModuleEndpoints.cs:138` | Record the Windows user and process or console identity at login (loopback peer process lookup is not trivial); at minimum issue one token per operator and log a token label. |
| R-23 | Medium | CodeGate `scan-path` accepts any string up to 512 characters as a path. It does not call `InputValidator.IsAbsolutePath` and has no allow-list, so an Analyst can make the service account read and scan any file or folder it can reach, and the findings come back. | `app/Api/ModuleEndpoints.cs:109-137`, compare `app/Api/ResponseEndpoints.cs:132` | Require an absolute path, reject `..` and UNC (`\\`) paths, and restrict to configured scan roots. |
| R-24 | Medium | Mobile bridge is functionally inconsistent with a loopback-only bind. Pairing payload advertises `Request.Host`, which on a loopback bind is `127.0.0.1`, so a phone cannot enroll unless something proxies the port. If it is proxied, the four ingest routes are unauthenticated by design (6-digit code, R-14) and exposed. The `Host` header is client-controlled. | `app/Api/MobileBridgeEndpoints.cs:40-44`, `app/Security/ApiSecurityMiddleware.cs:53-60`, `Config/PlatformConfiguration.cs:37-42` | Decide the deployment (Q-06). Either state "not network reachable, test-only" in `SECURITY.md`, or add a separate mobile listener with TLS, rate limits and a configured public base URL, never the request Host. |
| R-25 | Medium | Backup restore bounds only the declared entry size. The copy to the temporary file is not capped by bytes actually written, so a crafted archive can fill the temp volume of the service account. The temporary file is created in the service temp folder. | `Database/BackupExportService.cs:127,143-144,167` | Copy with a byte cap equal to the limit and abort when exceeded; place the temp file next to the database. |
| R-26 | Low | Sessions are not rotated or revoked on a new login, expire only by absolute time, and expired entries are removed only when that session id is presented again. Unbounded growth is possible after repeated logins by a valid token holder. No sliding idle timeout. | `app/Security/LocalSessionService.cs:38-43,78-82` | Sweep expired entries in the scheduler; cap sessions per role; add an idle timeout. |
| R-27 | Low | The token helper puts the operator token on the clipboard and in a user-scope variable, which clipboard history and other processes of that user can read. | `scripts/Initialize-ResponseAuthorization.ps1:6-12` | Write the token to a file with an ACL for the service account and show it once on screen. |
| R-28 | Low | Error text is passed to the client. Endpoint guards return `ex.Message` for argument errors, and the DevOps sync result returns the exception message and the script path. | `app/Api/MobileBridgeEndpoints.cs:90,95`, `app/DevOps/DevHubStatusService.cs:72` | Return fixed messages; keep detail in `error.log`. |
| R-29 | Low | Exception logging writes the full stack trace to `error.log`; the log is readable through the log files and the anonymous `/api/logs` route (R-01). Whether `data` payloads in `app.log` can carry sensitive values was not audited (no redaction helper exists). | `Logs/StructuredLogService.cs:103-108`, no `redact` or `mask` code found in `Logs/` | Add a redaction step for known keys; gate `/api/logs` (R-01). |
| R-30 | Low | Dependency pinning is loose. Packages sit at mixed patch levels (`Microsoft.Data.Sqlite` 10.0.9 against `Hosting.WindowsServices` 10.0.0, `System.Security.Cryptography.ProtectedData` 10.0.0), there is no `Directory.Packages.props` and no lock file, and `Microsoft.Web.WebView2` is 1.0.3537.50. Nothing was scanned for advisories. | `RoamSentinel.csproj:35-38`, `Console/RoamSentinel.Console.csproj:14`, `tests/RoamSentinel.Tests/RoamSentinel.Tests.csproj:11-15` | Align to the current 10.0.x patch, enable `RestorePackagesWithLockFile`, and run `devhub secscan` (trivy) on a machine with the SDK. |
| R-31 | Low | `ROAMSENTINEL_PROGRAMDATA` redirects the data, config and log root. A process that can set the service environment can move the database. Low because it needs administrator rights. | `Core/RuntimePathService.cs:12,20` | Document it; ignore it when running as a service. |
| R-32 | Info | Update path. No self-update, update check or package download exists in code (`Update-MpSignature` only refreshes Defender signatures, `Response/ResponseService.cs:54`). Installer copies from a local publish folder; package integrity (hash or signature) is not verified. The installer refuses a drive root as install directory. | `scripts/Install-RoamSentinelService.ps1:38,75`, `scripts/Test-PublishOutput.ps1` (not read in detail) | To be confirmed by owner: how releases are distributed and verified. Sign the release folder and verify before install. |
| R-33 | Info | Deserialisation. Only `System.Text.Json` with typed targets or `JsonDocument` is used; no `BinaryFormatter`, `TypeNameHandling` or XML deserialiser was found. Imported CodeGate bundles are parsed as JSON (R-05 covers the missing signature check). | `Database/BackupExportService.cs:150`, `CodeGate/CodeGateBundleService.cs:50,101-102` | None. |
| R-34 | Info | No HTTPS and no HSTS: the app serves plain HTTP on loopback by design. Cookie `Secure=false` is consistent with that. Headers present: nosniff, X-Frame-Options DENY, Referrer-Policy, Permissions-Policy, CSP. Not set: `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`. | `app/Security/SecurityHeadersMiddleware.cs:11-24` | Add COOP and CORP `same-origin`; revisit TLS if R-24 is resolved by a network listener. |
| R-35 | Info | `.env.example` draft (`queue/register/proposals/RoamSentinel-20261107-002/.env.example`) lists 18 names that all exist in the configuration classes. It omits `Response__DryRun` (`Config/PlatformOptions.cs:63`), `AccessControl__SessionMinutes` and `ROAMSENTINEL_PROGRAMDATA` (`Core/RuntimePathService.cs:12`). A root `.env.example` already exists. Treat the draft as unreviewed. | as listed | Add the three names to the root file, then discard the draft. |

## 5. Documentation consistency
| Item | Document says | Code or fact |
|---|---|---|
| README version | `0.20.0-preview` (`README.md:11`) | `VERSION` is 0.21.0 |
| README and `SECURITY_MODEL.md` auth | "authenticated loopback API" (`README.md:5`, `SECURITY_MODEL.md:11`) | Writes only; reads are anonymous (R-01) |
| README, `INSTALL.md`, `SECURITY_MODEL.md` DPAPI | DPAPI local secret storage (`README.md:27`, `INSTALL.md:29`, `SECURITY_MODEL.md:24`) | Store exists but is not used for tokens or keys (R-15) |
| `SECURITY_MODEL.md` kill protection | essential processes protected (`SECURITY_MODEL.md:56`) | Not implemented (R-04) |
| `SECURITY.md` route count and API.md | 101 routes: 65 GET, 36 POST | Counted again: 65 `MapGet`, 36 `MapPost` calls in `app/` and `Dashboard/`; matches |
| `AGENTS.md` | Setup and Lint commands "_fill in_" | Open (owner) |
| `docs/` file naming | `docs/standards/documentation.md` says no dated files | This file is dated at the owner's request; fold it into `SECURITY.md` after the patches (section 7) |

## 6. Areas checked without a finding
| Area | Result | Evidence |
|---|---|---|
| Path traversal in archive handling | Restore reads two fixed entry names and never extracts by entry name | `Database/BackupExportService.cs:137-141` |
| Command injection | No user text is concatenated into a script. IP, path and name values go through environment variables; `DevHubStatusService` only accepts the words `push` and `pull` | `app/Infrastructure/PowerShellRunner.cs:32-37`, `app/DevOps/DevHubStatusService.cs:31-40` |
| CSRF on writes | Session plus `X-RoamSentinel-CSRF` required; login and the four mobile routes are exempt (SameSite=Strict covers login) | `app/Security/ApiSecurityMiddleware.cs:15-44` |
| Static front end | Template strings that were sampled escape text with `escapeHtml`; the sampled unescaped placeholders are numbers, timestamps and fixed labels. 59 `innerHTML` sites exist and were not each audited (R-20 stays open). The CSRF token sits in `sessionStorage`, not `localStorage` | `public/app.js:2246-2253`, `public/app.js:9,1701` |
| Config validation | Positive-number and percentage checks, token length 16 to 512, absolute http(s) URLs for providers | `Config/PlatformConfiguration.cs:37-139` |

## 7. Proposed patch plan (ordered by risk; none applied)
Each step is a separate, reviewable change for a later claim. Tests named are existing or to be added.

| Step | Fixes | Change | Test |
|---|---|---|---|
| 1 | R-01 | In `ApiSecurityMiddleware`, require a Viewer session for `/api/*` reads except `/api/auth/session`; update the front end to log in first | Update TC-066; add a test that anonymous GET returns 401 |
| 2 | R-02, R-27 | Installer provisions tokens to a service-readable protected file or machine-scope setting and sets the service account explicitly; stop copying the token to the clipboard | Installer rehearsal (`Invoke-OfflineVmReleaseRehearsal.ps1`) |
| 3 | R-23 | Validate `scan-path` with `InputValidator.IsAbsolutePath`, reject UNC and `..`, restrict to configured roots | New test in `SecurityHardeningTests` |
| 4 | R-22 | Per-operator token labels recorded as the audit actor | Audit tests |
| 5 | R-03, R-14, R-26 | Login and pairing attempt limits with audit; session sweep and cap; idle timeout | New unit tests on `LocalSessionService` |
| 6 | R-04 | Protected process list (system, csrss, lsass, services and similar) in `KillProcess` | Response tests |
| 7 | R-25, R-06 | Byte-capped restore copy; clear `-wal` and `-shm`; keep temp file beside the database | Backup tests |
| 8 | R-08 | Refuse `http` provider URLs and `VerifyTls=false` outside Development | Config tests |
| 9 | R-24, R-18 | Decide the mobile deployment (Q-06); validate `Host` against loopback names | Endpoint tests |
| 10 | R-28, R-29 | Fixed client error messages; redaction helper in the log service | Log tests |
| 11 | R-30, R-35 | Align package patch levels, add a lock file, run `devhub secscan`; update the root `.env.example` | Restore and build on a machine with the SDK |
| 12 | Documentation | Correct README, `INSTALL.md` and `SECURITY_MODEL.md` claims listed in section 5, then fold this file into `SECURITY.md` and retire the dated name | Doc review per format section 5 |

## 8. What could not be verified
- Nothing was built or run. Test counts, pass results and runtime behaviour (cookie flags on the wire, response codes, the service account actually in use) are unverified.
- Package advisories were not checked (no restore, no scanner).
- `public/app.js` was sampled, not audited line by line.
- `scripts/Test-PublishOutput.ps1`, `Publish-RoamSentinel.ps1` and the git-hook scripts were not read in detail, so release integrity checks (R-32) are unconfirmed.
- Behaviour of SQLite WAL files after restore (R-06) was not tested.

## Open questions
- To be confirmed by owner: Q-01 Should reads require a Viewer session (step 1)?
- To be confirmed by owner: Q-02 Which account runs the service, and where do service tokens live?
- To be confirmed by owner: Q-06 Is the mobile bridge meant to be reachable from a phone on the network, and through which listener or proxy (R-24)?
- To be confirmed by owner: Q-07 Is individual operator accountability required, or is a role-level audit actor enough (R-22)?
- To be confirmed by owner: Q-08 How are releases distributed, and is a signature or hash check required before install (R-32)?
- To be confirmed by owner: Q-09 Which scan roots may CodeGate `scan-path` read (R-23)?

## Sources
- Code: `app/Program.cs`, `app/Security/*.cs`, `app/Api/*.cs`, `app/Infrastructure/PowerShellRunner.cs`, `app/DevOps/DevHubStatusService.cs`, `Config/PlatformConfiguration.cs`, `Core/RuntimePathService.cs`, `Response/ResponseService.cs`, `Database/BackupExportService.cs`, `Database/*Repository.cs` (SQL text search), `MobileBridge/MobileBridgeService.cs`, `Logs/StructuredLogService.cs`, `public/app.js`.
- Build and config: `RoamSentinel.csproj`, `Console/RoamSentinel.Console.csproj`, `tests/RoamSentinel.Tests/RoamSentinel.Tests.csproj`, `appsettings.json`, `.gitignore`, `scripts/Install-RoamSentinelService.ps1`, `scripts/Initialize-ResponseAuthorization.ps1`.
- Documents: `docs/SECURITY.md`, `docs/DOCUMENTATION_INDEX.md`, `docs/API.md`, `docs/SRS.md`, `README.md`, `INSTALL.md`, `SECURITY_MODEL.md`, `AGENTS.md`; hub standards `docs/standards/security.md`, `documentation-format.md`, `documentation.md`; unreviewed draft `queue/register/proposals/RoamSentinel-20261107-002/.env.example` (names only).
