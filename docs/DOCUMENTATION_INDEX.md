# Documentation Index — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Documentation Index · pack item 11 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Profile
Profile: **Full** (see `docs/standards/documentation-format.md` in the hub). All eleven pack items exist, were written from the code on 2026-11-17 and were checked against the code by an independent reviewer on 2026-11-17 (Status: Reviewed 2026-11-17). The owner has not yet accepted them.

## 2. Pack coverage
| # | Item | File | Status | Last verified |
|---|---|---|---|---|
| 1 | Requirements | `SRS.md` | Reviewed; FR/NFR IDs traced to test cases | 2026-11-17 |
| 2 | Design | `ARCHITECTURE.md` | Reviewed | 2026-11-17 |
| 3 | Database | `DATABASE.md` | Reviewed; 46 tables, 18 migrations | 2026-11-17 |
| 4 | API | `API.md` | Reviewed; 101 routes (65 GET, 36 POST), CLI switches, outbound calls | 2026-11-17 |
| 5 | Test plan | `TEST_PLAN.md` | Reviewed; suite counted (96 methods, 106 cases), not run | 2026-11-17 |
| 6 | Installation | `INSTALLATION.md` | Reviewed; steps not executed | 2026-11-17 |
| 7 | Deployment and maintenance | `OPERATIONS.md` | Reviewed | 2026-11-17 |
| 8 | Security | `SECURITY.md` | Reviewed; risk register R-01..R-21 | 2026-11-17 |
| 9 | User guide | `USER_GUIDE.md` | Reviewed; thin: written from the page source, no screenshots | 2026-11-17 |
| 10 | Admin guide | `ADMIN_GUIDE.md` | Reviewed | 2026-11-17 |
| 11 | Index | `DOCUMENTATION_INDEX.md` | this file (Reviewed) | 2026-11-17 |

## 3. Other documents
| File | What it is |
|---|---|
| `CHANGELOG.md` (app root) | Release log, rolled up by devhub; never edited by hand |
| `README.md`, `AGENTS.md`, `CLAUDE.md` (app root) | Canonical entry files. README still says version 0.20.0-preview and links to older documents |
| `CODE_REVIEW_2026-11-27.md` | Read-only security and consistency review of 2026-11-27 (findings R-22 to R-35 with file:line, patch plan, Q-06 to Q-09). Dated by owner request; to be folded into `SECURITY.md` once the patches land. Draft, not yet reviewed by a second person |
| `RETIREMENT.md` | Proposed disposition of 27 entries (26 older documents plus the canonical `DATABASE.md`, marked Keep); nothing moved yet |
| `OFFLINE_VM_DEPLOYMENT.md`, `OFFLINE_VM_RELEASE_CHECKLIST.md` | Kept because a test reads them (TC-023); see `RETIREMENT.md` |
| Older documents in `docs/` and the app root | Source material pending the owner's decision in `RETIREMENT.md`; they are not part of the canonical set |

## 4. Open questions across the pack
- To be confirmed by owner: Who owns the application (header Owner field in every document)?
- To be confirmed by owner: Should read routes require a session (Q-01, R-01; 60 of 65 GET routes are open today)?
- To be confirmed by owner: Service account and token provisioning (Q-02, R-02).
- To be confirmed by owner: Does the DevOps feature stay in a security product (Q-03, R-07)?
- To be confirmed by owner: Wire or remove the unused DPAPI store (Q-04, R-15).
- To be confirmed by owner: Relabel unbuilt module capabilities as Planned (Q-05, R-11).
- To be confirmed by owner: Current test pass rate at 0.21.0 (the recorded results are older).
- To be confirmed by owner: Approval of `RETIREMENT.md`.
- To be confirmed by owner: Mobile bridge reachability, operator accountability, release verification and CodeGate scan roots (Q-06 to Q-09 in `CODE_REVIEW_2026-11-27.md`).

## Sources
- The ten documents above, `RETIREMENT.md` and `CODE_REVIEW_2026-11-27.md`.
- Code and files in `apps/RoamSentinel` as of 2026-11-17.
