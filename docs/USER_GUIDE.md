# User Guide — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | User Guide · pack item 9 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
This guide is for the person who uses the RoamSentinel dashboard day to day: reading posture and alerts, reviewing agents and code, and running the actions their role allows. Setup and configuration are in `ADMIN_GUIDE.md` and `INSTALLATION.md`. Control names are copied from `public/index.html` and `public/app.js`; screens were not opened in this review, so layout details are not described.

## 2. Open the dashboard
Open `http://127.0.0.1:5117` in a browser on the same machine, or start the "RoamSentinel Management Console" shortcut (a window that shows the same dashboard). The address works only on the host itself.

Reading most pages needs no sign-in (CodeGate submission and push details and the CSV exports need Analyst). Anything that changes something needs a role (section 3).

## 3. Sign in and roles
Use the "Response authorization" panel: type your token in "Operator token" and press "Unlock". The state text changes from "Locked for this browser session" to your role. Ask the administrator for a token that matches the work you do.

| Role | What you can do |
|---|---|
| Viewer | Read the views that need no sign-in (everything except CodeGate details and CSV exports) |
| Analyst | Also resolve alerts, mark false positives, enrich indicators, manage local indicators, run CodeGate scans, change Device Integrity finding status, export CodeGate CSVs |
| Administrator | Also run scans, block or unblock addresses, kill processes, block agents, change settings, export backups, create pairing codes |

A session lasts 30 minutes and ends when the service restarts. If a button answers "role is required", your token does not allow it.

## 4. Workspaces and views
Choose a bundle in the "Active Bundle" dropdown; each shows its own tabs.

| Workspace | What it is for |
|---|---|
| Protect (Device Shield) | Posture Overview, Alerts, Device Integrity, Malware Defense, Live Processes, Outbound Flows |
| Govern (AI & CodeGate) | AI Agent Governance, CodeGate & Supply Chain, MITRE ATT&CK, Threat Intel |
| DevOps (Fleet & Sync) | Sync Pulse & Fleet, Active Worktrees, Cycles & Reports |
| Admin (Audit & Config) | Settings, Response History, Audit Log, Companion Devices, App Activity |

The assignment follows the workspace manifest (`app/Modules/ModuleExperienceService.cs:129-160`) and the built-in fallback in `public/app.js:31-60`.

## 5. Common tasks
### Review the current posture
Open Posture Overview. It shows the overall risk score (0 to 100; bands start at 20, 45, 70 and 90) and counts. The page refreshes itself about every 8 seconds while it is open (`public/app.js:357`); behind it the data is cached for 8 seconds, so it is a periodic poll, not a live stream.

### Work through alerts (Analyst)
Open Alerts. Each alert shows the rule, severity, and the ATT&CK technique. Use resolve, or false positive with a note (up to 4000 characters). Both are recorded in the audit log with your role. Use "Triage Alerts" on the overview to jump there.

### Check a process or connection
Live Processes and Outbound Flows list what is running and connected, with a risk value. Administrators can block a remote address with "Block remote IP" / "Block", or press "Stop" on a process. Stop a process only when you are sure; the app does not protect essential Windows processes (R-04).

### Run a scan (Administrator)
Use "Quick scan", "Full scan" or "Deep scan". These start Microsoft Defender scans; the result appears in Response History. "File malware check" with "Scan" runs a Defender scan on one absolute file path. Scans need an elevated service or console.

### Govern AI agents
AI Agent Governance lists detected agents (for example Claude Code and similar tools), where they run from, their risk and network activity. Administrators can authorize or block an agent. "Block unapproved apps" blocks every agent that is not authorized. The MCP review shows tool-call verdicts (Allow, Warn, Block); these are advice only and nothing is stopped automatically.

### Review code with CodeGate (Analyst)
Open CodeGate & Supply Chain. Paste content or give a path and press "Analyze". The verdict is allow, warn or block with the findings. Use "Export submissions CSV", "Export git pushes CSV", "Export bundles CSV" for reports.

### Companion devices
Companion Devices lists enrolled phones. An Administrator uses "Create pairing code" (valid 10 minutes); "Copy scan payload" copies the pairing link for the device app.

### Threat intelligence
The Threat Intel view enriches an indicator (address, domain or hash) with the providers that the administrator enabled, and lets analysts keep a local list of indicators.

### Backups and housekeeping (Administrator)
"Export backup" downloads a ZIP. "Purge reviewed alerts" removes all stored security events and findings, not only reviewed ones (R-13); export a backup first.

### Appearance
"Theme: System" cycles system, light and dark. The choice is kept in the browser.

## 6. Limits to keep in mind
- Detection runs when a client asks (the open dashboard asks about every 8 seconds) and from a background task about every 5 minutes; it is not a continuous sensor.
- Mobile network events and mobile policy are not collected (Partial).
- Insider Risk shows a summary only (Partial).
- The dashboard has no restore function; restores are done by the administrator.

## Open questions
- To be confirmed by owner: The wording of buttons after the next UI change.
- To be confirmed by owner: Whether Viewer sign-in will become mandatory for reading (Q-01); this guide would then add a sign-in step.
- To be confirmed by owner: Screenshots to include (none were captured).

## Sources
- Code: `public/index.html`, `public/app.js`, `app/Api/*.cs`, `Detection/DetectionEngine.cs`.
- Existing documents absorbed: root `README.md`, `ADMIN_GUIDE.md`, `docs/MODULE_EXPERIENCE_ARCHITECTURE.md`, `docs/PASS10_DASHBOARD_ARCHITECTURE.md`.
