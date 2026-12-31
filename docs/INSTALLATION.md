# Installation Guide — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Installation Guide · pack item 6 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
How to build, run and install RoamSentinel on a Windows host: a developer run from source, and a Windows Service install from a published build. The steps are taken from the scripts in `scripts/` and the old `INSTALL.md`. They were not executed in this review. Anything the sources do not establish is marked "To be confirmed by owner".

## 2. Requirements
| Item | Requirement | Source |
|---|---|---|
| OS | Windows 10 or 11 (project targets `net10.0-windows`) | `RoamSentinel.csproj`, `INSTALL.md` |
| Build | .NET 10 SDK (`dotnet --list-sdks` must show a 10.0 version) | `INSTALL.md` |
| PowerShell | 5.1 or later | `INSTALL.md` |
| Native integrations | Microsoft Defender, Windows Firewall | `INSTALL.md` |
| Privileges | Administrator rights for the service install and for privileged response actions | `scripts/Install-RoamSentinelService.ps1:11` |
| WebView2 runtime | Needed by the Management Console (WPF + WebView2 1.0.3537.50). To be confirmed by owner: whether the installer checks for the runtime | `Console/RoamSentinel.Console.csproj` |
| Port | `127.0.0.1:5117` free | `Config/PlatformConfiguration.cs:37-42` |
| Network | None required. Threat-intel providers are optional and need outbound HTTPS | `docs/API.md` section 6 |

XAMPP, Apache, PHP and MySQL are not used. Do not put RoamSentinel behind a reverse proxy; the app accepts loopback binding only.

## 3. Run from source (development)
1. Open a PowerShell in the repository folder `apps\RoamSentinel`.
2. `dotnet restore .\RoamSentinel.slnx`, `dotnet build .\RoamSentinel.slnx`, optionally `dotnet test .\RoamSentinel.slnx --no-build`.
3. Create the tokens (section 5).
4. `.\scripts\start.ps1` (runs `dotnet run`). Open `http://127.0.0.1:5117`. Stop with Ctrl+C or `.\scripts\stop.ps1`.
5. Start PowerShell as Administrator for the privileged actions (kill process, firewall, startup items, some Defender operations).

## 4. Install as a Windows Service
Run in an elevated PowerShell from the repository folder.

1. Publish: `.\scripts\Publish-RoamSentinel.ps1 -Profile Workstation` (parameters `-Runtime` default `win-x64`, `-Output`, `-Profile`, `-FrameworkDependent`; `scripts/Publish-RoamSentinel.ps1:2-8`). The profile is written to `install-profile.json`.
2. Install: `.\scripts\Install-RoamSentinelService.ps1 -PublishDirectory .\artifacts\publish\win-x64 -Profile Workstation`.
   - Default install directory `%ProgramFiles%\RoamSentinel` (`-InstallDirectory`).
   - The script validates the publish output (`Test-PublishOutput.ps1`), stops running console processes, empties the install directory, copies the files, creates `%ProgramData%\RoamSentinel\{data,logs,config}`, registers the service `RoamSentinel` with delayed automatic start, the scheduled task `RoamSentinel service start` (`scripts/Set-RoamSentinelServiceStart.ps1`) and display name "RoamSentinel Endpoint Security", sets recovery to restart after 5, 15 and 60 seconds, and starts the service (`scripts/Install-RoamSentinelService.ps1:56-98`). It starts before any token exists, so login stays refused until step 3 is done and the service is restarted.
   - For every profile except `AgentOnly` it also creates the shortcut "RoamSentinel Management Console.lnk" in the all-users Start Menu Programs folder and "RoamSentinel.lnk" on the Public Desktop (`scripts/Install-RoamSentinelService.ps1:100-118`).
3. Provision tokens (section 5) before the first login.
4. Restart the service (`Restart-Service RoamSentinel`) so it reads the tokens, and open `http://127.0.0.1:5117`.

Profiles (`scripts/Publish-RoamSentinel.ps1`, `scripts/Install-RoamSentinelService.ps1`):
| Profile | Use | Console |
|---|---|---|
| Workstation | Full install on a desktop | Installed |
| AgentOnly | Headless machine (for example Server Core) | Not installed |
| CodeGateVm | Offline VM hosting Git repositories and CodeGate hooks; build with `.\scripts\Invoke-OfflineVmReleaseRehearsal.ps1 -FrameworkDependent -Output .\artifacts\offline-vm-release` | Installed (the Console is excluded only for AgentOnly: `scripts/Publish-RoamSentinel.ps1:35`, `scripts/Test-PublishOutput.ps1:33-34`) |

The install is Partial for unattended use: the script sets no tokens, no service account and no folder permissions (R-02, R-19 in `SECURITY.md`). The service runs under whatever account `New-Service` defaults to; the owner has not stated the intended account (Q-02).

## 5. Configure access tokens
The login fails closed when no token is configured. Tokens are 16 to 512 characters.

| Key | Role |
|---|---|
| `AccessControl:ViewerToken` | Viewer |
| `AccessControl:AnalystToken` | Analyst |
| `AccessControl:AdministratorToken` | Administrator |
| `Response:OperatorToken` | Administrator fallback |

Environment form uses double underscores (for example `AccessControl__AdministratorToken`). `scripts\Initialize-ResponseAuthorization.ps1` generates an operator token, stores it as the user-scope variable `Response__OperatorToken` and copies it to the clipboard.

Important: a user-scope variable is not visible to a Windows Service. For the service, tokens must come from machine-scope environment variables or `%ProgramData%\RoamSentinel\config\appsettings.json`. The old `INSTALL.md` describes only the user-scope method. To be confirmed by owner: the supported way to give tokens to the service (Q-02, R-02). Never commit token values.

Optional providers use `ThreatIntel__<Provider>__Enabled` and `__ApiKey` for `VirusTotal`, `AbuseIpDb`, `AlienVaultOtx`, `Misp`. Keep `ThreatIntel__Misp__VerifyTls` at its default (R-08). Key names only are listed here.

## 6. Where files go
| Item | Location | Source |
|---|---|---|
| Binaries | `%ProgramFiles%\RoamSentinel` | `Install-RoamSentinelService.ps1:5` |
| Database | `%ProgramData%\RoamSentinel\data\roamsentinel.db` | `Core/RuntimePathService.cs:35-41` |
| Logs | `%ProgramData%\RoamSentinel\logs\{app,security,response,error}.log` | `Logs/StructuredLogService.cs` |
| Optional overrides | `%ProgramData%\RoamSentinel\config\appsettings.json` | `Core/RuntimePathService.cs:35-41` |
| Folder override | environment variable `ROAMSENTINEL_PROGRAMDATA` | `Core/RuntimePathService.cs:12` |

The repository-root `data\` folder holds a legacy 209 MB database that the installed service does not use (R-12).

## 7. Verify the install
1. `Get-Service RoamSentinel` shows Running.
2. Browser: `http://127.0.0.1:5117` loads the dashboard; `GET /api/database/status` returns the latest migration (2026092702 in this version).
3. Sign in with a configured token; the "Response authorization" panel shows "<role> session" (`public/app.js:1690`).
4. Run `scripts\Test-OfflineVmReadiness.ps1` for the offline VM profile.

## 8. Upgrade
Re-run publish and install. The installer empties the install directory but leaves ProgramData; migrations run at start. Take a backup first (`OPERATIONS.md` section 5). To be confirmed by owner: the supported downgrade path (none found; migrations only move forward).

## 9. Uninstall
`.\scripts\Uninstall-RoamSentinelService.ps1` (elevated) removes the start task, stops and deletes the service and removes the shortcuts. ProgramData is kept on purpose; delete it manually to remove all data.

## Open questions
- To be confirmed by owner: Which account should run the service and how should tokens reach it (Q-02)?
- To be confirmed by owner: Is the WebView2 runtime a prerequisite the installer must check?
- To be confirmed by owner: Should the install script set ACLs on the ProgramData folders (R-19)?
- To be confirmed by owner: Is a signed installer package planned? Only scripts exist today (the archived INSTALLER_READINESS note is stale at version 0.20.0-preview).

## Sources
- Code: `scripts/Publish-RoamSentinel.ps1`, `Install-RoamSentinelService.ps1`, `Uninstall-RoamSentinelService.ps1`, `Initialize-ResponseAuthorization.ps1`, `start.ps1`, `stop.ps1`, `Test-PublishOutput.ps1`, `Config/PlatformConfiguration.cs`, `Core/RuntimePathService.cs`, `.env.example` (key names only).
- Existing documents absorbed: root `INSTALL.md`, `docs/INSTALLER_READINESS.md`, `docs/OFFLINE_VM_DEPLOYMENT.md`, `docs/OFFLINE_VM_RELEASE_CHECKLIST.md`.
