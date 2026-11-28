# Retirement Manifest — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Retirement Manifest · `docs/standards/documentation-format.md` section 7 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Approved by owner 2026-11-17; trash queued (script `retire_roamsentinel_docs.py`, devhub to-trash, centre dev); README links and dangling cites already updated |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
Proposed disposition for every older document in `docs/` (20 files) and every loose document at the app root, now that the canonical set (SRS, ARCHITECTURE, DATABASE, API, TEST_PLAN, INSTALLATION, OPERATIONS, SECURITY, USER_GUIDE, ADMIN_GUIDE, DOCUMENTATION_INDEX) exists. `README.md`, `AGENTS.md`, `CLAUDE.md`, `CHANGELOG.md` and `VERSION` are canonical and are not listed. No older document was moved, deleted or edited by this manifest or its review (only the twelve canonical files were edited).

Dispositions: Merged (absorbed into a named canonical file), Evidence (sent to the dev trash with `devhub to-trash`, 30 days; git history keeps them after that), Keep (belongs to the canonical set, with a reason), Discard.

## 2. Manifest
| # | File | Disposition | Target or reason |
|---|---|---|---|
| 1 | `docs/ARCHITECTURE_AUDIT.md` | Evidence | Audit of the early prototype (before the current layering); history, not current design |
| 2 | `docs/BROADENED_SCOPE.md` | Evidence | Scope proposal; the still-planned parts are in `SRS.md` (Planned items) and `ARCHITECTURE.md`. README links to it |
| 3 | `docs/COMMERCIAL_READINESS_REVIEW.md` | Evidence | A dated readiness review; not documentation |
| 4 | `docs/DATABASE.md` | Keep | This is the canonical `DATABASE.md`, rewritten in place (46 tables from the migrations; the old table list was wrong, old text is in git history). It must not be archived with the Merged files |
| 5 | `docs/DETECTION_ENGINE.md` | Merged | `SRS.md` (FR-DET), `ARCHITECTURE.md`, `DATABASE.md` (rule seeds) |
| 6 | `docs/INSTALLER_READINESS.md` | Evidence | A readiness review for 0.20.0-preview; the still-true steps are in `INSTALLATION.md` |
| 7 | `docs/MITRE_ATTACK_MAPPING.md` | Merged | `DATABASE.md` (14 seeded techniques) and `SRS.md` (FR-DET) |
| 8 | `docs/MODULAR_ARCHITECTURE.md` | Merged | `ARCHITECTURE.md` (components, modules, R-11) |
| 9 | `docs/MODULE_EXPERIENCE_ARCHITECTURE.md` | Merged | `ARCHITECTURE.md`, `USER_GUIDE.md` (workspaces) |
| 10 | `docs/OFFLINE_VM_DEPLOYMENT.md` | Keep | A test reads it and asserts its text (`tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:283-339`, TC-023: it reads the file at `:293-296` and asserts its text at `:324-334`). Move the content into `INSTALLATION.md` only after that test is changed |
| 11 | `docs/OFFLINE_VM_RELEASE_CHECKLIST.md` | Keep | Same test asserts that the file exists (`:335-338`) and that the runbook names it (`:325`); it does not read the checklist text (TC-023) |
| 12 | `docs/PASS10_DASHBOARD_ARCHITECTURE.md` | Evidence | Build-pass note (programme history); facts absorbed into `ARCHITECTURE.md` and `API.md` (14 dashboard routes, not ten) |
| 13 | `docs/PASS11_LOGGING_AND_AUDIT.md` | Evidence | Build-pass note; facts absorbed into `OPERATIONS.md` |
| 14 | `docs/PASS12_SECURITY_HARDENING.md` | Evidence | Build-pass note; facts absorbed into `SECURITY.md` |
| 15 | `docs/PASS8_RESPONSE_ENGINE.md` | Evidence | Build-pass note; facts absorbed into `SRS.md` (FR-RESP) and `SECURITY.md` |
| 16 | `docs/PASS9_AI_AGENT_GOVERNANCE.md` | Evidence | Build-pass note; facts absorbed into `SRS.md` (FR-AGT, FR-MCP) |
| 17 | `docs/PERSONAL_PROTECTION_AND_STAGING_GATE.md` | Merged | `SRS.md`, `ADMIN_GUIDE.md`. README links to it |
| 18 | `docs/RSAS-v1.0.md` | Evidence | 37 KB architecture contract, mostly Planned; a design history. Keep a short Planned summary in `SRS.md` (FR-PLN-001). README links to it |
| 19 | `docs/TELEMETRY_ENGINE.md` | Merged | `SRS.md` (FR-TEL), `ARCHITECTURE.md` |
| 20 | `docs/THREAT_INTELLIGENCE.md` | Merged | `SRS.md` (FR-TI), `API.md` (providers) |
| 21 | `ADMIN_GUIDE.md` (root) | Merged | `docs/ADMIN_GUIDE.md`, `OPERATIONS.md` |
| 22 | `ARCHITECTURE.md` (root) | Merged | `docs/ARCHITECTURE.md`. Its tail ("Native Windows Application") is stale: the console is a WebView2 shell |
| 23 | `INSTALL.md` (root) | Merged | `INSTALLATION.md`. Its user-scope token advice does not work for a service (R-02) |
| 24 | `ROADMAP.md` (root) | Merged | `SRS.md` (non-goals, FR-PLN-001). Owner may prefer to keep it as a planning note |
| 25 | `SECURITY_MODEL.md` (root) | Merged | `SECURITY.md`. Several claims failed verification (section 4) |
| 26 | `TESTING.md` (root) | Merged | `TEST_PLAN.md` |
| 27 | `LICENSE` (root) | Keep | Legal file, not documentation; currently a 460-byte placeholder the owner must complete |

## 3. Counts
| Disposition | Count |
|---|---|
| Merged | 13 |
| Evidence | 10 |
| Keep | 4 |
| Discard | 0 |
| Total | 27 |

## 4. Claims in old documents that failed verification
Left out of the canonical set:
- Version 0.20.0-preview (`README.md`, `INSTALLER_READINESS.md`); the code is 0.21.0.
- Kill action protects essential Windows processes (`SECURITY_MODEL.md`); it does not (R-04).
- "Authenticated loopback API"; reads are unauthenticated (R-01).
- Back up `data\roamsentinel.db`; the live file is under `%ProgramData%\RoamSentinel\data\`.
- Management Console is native WPF with Windows controls; it is a WebView2 shell with a fixed URL.
- Ten dashboard sections; the code has 14 dashboard routes.
- Imported CodeGate rules are not activated; they are.
- "Purge reviewed" alerts; it deletes all events and findings (R-13).
- The old DATABASE table list ("the initial migration creates ..."); there are 46 tables from 18 migrations.
- "The agent runs continuously and collects telemetry"; collection is on demand plus a 300 s scheduler task.
- DPAPI secret storage in use; the store exists but nothing calls it (R-15).
- Tokens as user environment variables for the service; a service does not read them (R-02).

## 5. Owner decisions needed
1. Approve the manifest, then send Evidence files (10) and Merged files (13) to the dev trash with `devhub to-trash --centre dev` (recoverable for 30 days). Update `README.md` links first: it points to root `ARCHITECTURE.md`, `INSTALL.md`, `ADMIN_GUIDE.md`, `SECURITY_MODEL.md`, `TESTING.md`, `ROADMAP.md` and several `docs/` files.
2. The offline VM runbook and checklist are bound to a test (TC-023). Decide: keep them as they are, or merge them into `INSTALLATION.md` and change the test in the same step.
3. RSAS-v1.0 and BROADENED_SCOPE hold planned scope not yet built. Decide whether they are history (Evidence) or a living roadmap that should stay in the repository.
4. Canonical documents cite files that are proposed to move out of the repository (`RSAS-v1.0.md` in SRS FR-PLN-001 and NFR-PERF-002; `BROADENED_SCOPE.md` in SRS FR-CG-010; `INSTALLER_READINESS.md` and `COMMERCIAL_READINESS_REVIEW.md` in SRS FR-OPS-005 and INSTALLATION). Those cites will dangle after the move: reword them to the archive location, or keep the cited files, in the same step.
5. `docs/DATABASE.md` is the canonical file (row 4, Keep). Do not include it when moving the Merged files.

## Open questions
- To be confirmed by owner: Is `ROADMAP.md` still maintained?
- To be confirmed by owner: Should `LICENSE` be completed before any distribution?

## Sources
- Inventory: `docs/*.md` (20 files), root `*.md` and `LICENSE`, listed on 2026-11-17.
- Code checks behind section 4: see `SECURITY.md` and `ARCHITECTURE.md`.
- Standard: `docs/standards/documentation-format.md` section 7 (hub).
