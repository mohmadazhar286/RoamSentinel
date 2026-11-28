# Database and Data Dictionary — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Database and Data Dictionary · pack item 3 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Stores overview
| Store | Engine | Location | Used for |
|---|---|---|---|
| Main database | SQLite (Microsoft.Data.Sqlite 10.0.9, shared cache, pooling, foreign keys on, WAL) | `%ProgramData%\RoamSentinel\data\roamsentinel.db` by default: `Database:FilePath` = `roamsentinel.db` is resolved against the runtime data directory (`Database/SqliteConnectionFactory.cs:15,42-50`, `Core/RuntimePathService.cs:35-41`); root overridable with `ROAMSENTINEL_PROGRAMDATA` | All 46 tables below |
| Structured logs | JSON-lines text files | `%ProgramData%\RoamSentinel\logs\{app,security,response,error}.log` (`Logs/StructuredLogService.cs:43-49`) | Operational and security logs (not in the database) |
| Configuration | JSON file | `%ProgramData%\RoamSentinel\config\appsettings.json` (optional) and `config\<name>.secret` (DPAPI, unused, see SRS FR-CFG-005) | Overrides and secrets |
| Legacy JSON | `events.jsonl`, `agent-policy.json`, `ip-blocks.json` | Same folder as the database | One-time import only (`Database/LegacyDataImporter.cs:19-60`) |
| Backup archives | ZIP (`roamsentinel.db`, `manifest.json`, `RESTORE.txt`) | Created on demand (API download or CLI directory) | Backup and restore (`Database/BackupExportService.cs`) |
| Browser storage | `sessionStorage` key `roamsentinel.csrfToken`, `localStorage` key `roamsentinel.theme` | The viewer's browser | CSRF token and theme (`public/app.js:9,27`) |

The source tree also contains a git-ignored `data/` folder (a 209 MB `roamsentinel.db` with its `-wal` and `-shm`, plus legacy JSON files, observed 2026-11-17). It is a pre-ProgramData leftover; the current code does not open it unless `Database:FilePath` is set to it.

## 2. Tables or collections

46 tables (counted from the `CREATE TABLE` statements in `Database/Migrations/*.cs`; `schema_migrations` is created by the runner). Paths below are relative to `Database/Migrations/` unless a file name carries its folder.

| Table | Purpose | Defined in |
|---|---|---|
| `schema_migrations` | Applied migration versions | `DatabaseMigrationRunner.cs:55-66` |
| `security_events` | Alerts (dashboard events) with review state | `InitialSchemaMigration.cs:9-22; ResponseControlMigration.cs` |
| `detection_rules` | Rule catalogue (14 seeded) | `InitialSchemaMigration.cs:71-81; UnifiedDetectionMigration.cs` |
| `mitre_mappings` | Rule to ATT&CK technique links | `InitialSchemaMigration.cs:98-109; MitreCoverageMigration.cs` |
| `mitre_techniques` | ATT&CK catalogue (14 seeded) | `MitreCoverageMigration.cs` |
| `detection_findings` | Persisted rule findings with host and time | `MitreCoverageMigration.cs` |
| `threat_indicators` | Local IOCs and provider cache | `InitialSchemaMigration.cs:83-96; ThreatIntelligenceMigration.cs` |
| `response_actions` | Every response attempt with evidence | `InitialSchemaMigration.cs:111-124; ResponseControlMigration.cs` |
| `disabled_startup_items` | Recovery metadata for disabled startup items | `ResponseControlMigration.cs` |
| `audit_log` | Append-only audit trail | `InitialSchemaMigration.cs:153-166` |
| `system_settings` | Key/value settings and markers | `InitialSchemaMigration.cs:168-173` |
| `ip_blocks` | IPs blocked by RS | `InitialSchemaMigration.cs:175-179` |
| `telemetry_processes` | Process snapshots | `InitialSchemaMigration.cs:24-41; NormalizedTelemetryMigration.cs` |
| `telemetry_network` | Connection snapshots | `InitialSchemaMigration.cs:43-59` |
| `telemetry_startup` | Startup entry snapshots | `InitialSchemaMigration.cs:61-69` |
| `telemetry_scheduled_tasks` | Scheduled task snapshots | `NormalizedTelemetryMigration.cs` |
| `telemetry_services` | Windows service snapshots | `NormalizedTelemetryMigration.cs` |
| `telemetry_defender` | Defender status snapshots | `NormalizedTelemetryMigration.cs` |
| `telemetry_firewall` | Firewall profile snapshots | `NormalizedTelemetryMigration.cs` |
| `telemetry_ai_agents` | AI agent install/run snapshots | `NormalizedTelemetryMigration.cs` |
| `telemetry_suspicious_paths` | Suspicious path observations | `NormalizedTelemetryMigration.cs` |
| `agent_registry` | One row per agent executable path | `InitialSchemaMigration.cs:126-138; AgentGovernanceMigration.cs` |
| `agent_activity` | Agent state-change history | `InitialSchemaMigration.cs:140-151` |
| `agent_catalog` | Agent identity catalogue (15 seeded) | `AgentGovernanceMigration.cs; AgentCatalogSafetyMigration.cs; AgentGovernanceExpansionMigration.cs` |
| `agent_egress_rules` | Active agent firewall block rules | `AgentGovernanceExpansionMigration.cs` |
| `mcp_tool_events` | MCP tool-call audit | `McpGovernanceMigration.cs` |
| `device_integrity_inventory` | Current baseline per entity | `DeviceIntegrityMigration.cs` |
| `device_integrity_events` | Baseline change events | `DeviceIntegrityMigration.cs` |
| `device_integrity_findings` | Reviewable findings from change events | `ProtectionFindingsCodeGateMigration.cs` |
| `codegate_submissions` | CodeGate scans | `ProtectionFindingsCodeGateMigration.cs` |
| `codegate_findings` | Findings of a submission | `ProtectionFindingsCodeGateMigration.cs` |
| `codegate_git_pushes` | Git push audit | `CodeGateGitTraceabilityMigration.cs` |
| `codegate_git_push_files` | Changed files of a push | `CodeGateGitTraceabilityMigration.cs` |
| `codegate_offline_bundles` | Imported offline bundles | `CodeGateOfflineBundleMigration.cs` |
| `codegate_active_rules` | Regex rules activated from bundles | `AgentGovernanceExpansionMigration.cs` |
| `mobile_devices` | Enrolled companion devices | `MobileBridgeMigration.cs` |
| `mobile_pairing_sessions` | Pairing codes | `MobileBridgeMigration.cs` |
| `mobile_app_inventory` | Apps per device | `MobileBridgeMigration.cs` |
| `mobile_security_findings` | Findings reported by devices | `MobileBridgeMigration.cs` |
| `mobile_network_events` | Device network events (read only, no writer found) | `MobileBridgeMigration.cs` |
| `mobile_policy` | Mobile policy (one seeded row 'default') | `MobileBridgeMigration.cs` |
| `app_activity_inventory` | Installed app activity | `AppActivityMalwareGuardMigration.cs` |
| `app_activity_observations` | Per-scan app observations | `AppActivityMalwareGuardMigration.cs` |
| `malware_defender_detections` | Defender threat history copies | `AppActivityMalwareGuardMigration.cs` |
| `malware_file_observations` | Suspicious file hashes | `AppActivityMalwareGuardMigration.cs` |
| `protection_scheduler_tasks` | Scheduler task state | `ProtectionSchedulerMigration.cs` |

## 3. Columns
Types are SQLite declared types. Dates are ISO-8601 text. `Key` shows primary, unique and foreign keys as declared.

### `schema_migrations`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `version` | INTEGER | no | - | PK | migration version |
| `name` | TEXT | no | - | - | migration name |
| `applied_at` | TEXT | no | - | - | UTC ISO-8601 |

### `security_events`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `event_id` | TEXT | no | - | PK | alert id |
| `occurred_at` | TEXT | no | - | - | first seen |
| `last_seen_at` | TEXT | no | - | - | - |
| `category` | TEXT | no | - | - | - |
| `severity` | TEXT | no | - | - | - |
| `title` | TEXT | no | - | - | - |
| `detail` | TEXT | no | - | - | - |
| `occurrence_count` | INTEGER | no | 1 | - | - |
| `status` | TEXT | no | 'open' | - | added by 2026070407 |
| `resolution_note` | TEXT | no | '' | - | added by 2026070407 |
| `resolved_at` | TEXT | yes | NULL | - | added by 2026070407 |
| `resolved_by` | TEXT | no | '' | - | added by 2026070407 |

### `detection_rules`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `rule_id` | TEXT | no | - | PK | e.g. RS-EXEC-001 |
| `name` | TEXT | no | - | - | - |
| `description` | TEXT | no | - | - | - |
| `enabled` | INTEGER | no | 1 | - | 0/1 |
| `severity` | TEXT | no | - | - | Info/Low/Medium/High/Critical |
| `confidence` | INTEGER | no | 50 | - | - |
| `configuration_json` | TEXT | no | '{}' | - | rule parameters |
| `created_at` | TEXT | no | - | - | - |
| `updated_at` | TEXT | no | - | - | - |
| `category` | TEXT | no | 'General' | - | added by 2026070403 |
| `risk_weight` | INTEGER | no | 50 | - | added by 2026070403 |

### `mitre_mappings`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `mapping_id` | INTEGER | no | autoinc | PK | - |
| `rule_id` | TEXT | no | - | FK detection_rules(rule_id) ON DELETE CASCADE | - |
| `tactic` | TEXT | no | - | - | - |
| `technique_id` | TEXT | no | - | - | no FK to mitre_techniques |
| `technique_name` | TEXT | no | - | - | - |
| `subtechnique_id` | TEXT | yes | NULL | - | - |
| `mapping_type` | TEXT | no | 'Direct' | - | added by 2026070405; values seen: Direct, Parent, Legacy alias, Behavioral |

### `mitre_techniques`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `technique_id` | TEXT | no | - | PK | - |
| `name` | TEXT | no | - | - | - |
| `primary_tactic` | TEXT | no | - | - | - |
| `status` | TEXT | no | - | - | Current or Legacy |
| `replaced_by` | TEXT | yes | NULL | - | - |
| `url` | TEXT | no | - | - | - |
| `updated_at` | TEXT | no | - | - | - |

### `detection_findings`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `finding_id` | TEXT | no | - | PK | - |
| `rule_id` | TEXT | no | - | FK detection_rules(rule_id) ON DELETE CASCADE | - |
| `first_seen_at` | TEXT | no | - | - | - |
| `last_seen_at` | TEXT | no | - | - | - |
| `host` | TEXT | no | - | - | - |
| `severity` | TEXT | no | - | - | - |
| `risk_score` | INTEGER | no | - | - | - |
| `category` | TEXT | no | - | - | - |
| `title` | TEXT | no | - | - | - |
| `description` | TEXT | no | - | - | - |
| `evidence` | TEXT | no | - | - | - |
| `entity_type` | TEXT | no | - | - | - |
| `entity_id` | TEXT | no | - | - | - |
| `occurrence_count` | INTEGER | no | 1 | - | - |

### `threat_indicators`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `indicator` | TEXT | no | - | PK (with source) | - |
| `indicator_type` | TEXT | no | - | - | - |
| `reputation` | TEXT | no | - | - | - |
| `confidence` | INTEGER | no | - | - | - |
| `source` | TEXT | no | - | PK (with indicator) | - |
| `first_seen_at` | TEXT | no | - | - | - |
| `last_seen_at` | TEXT | no | - | - | - |
| `expires_at` | TEXT | yes | NULL | - | - |
| `metadata_json` | TEXT | no | '{}' | - | - |
| `description` | TEXT | no | '' | - | added by 2026070406 |
| `tags_json` | TEXT | no | '[]' | - | added by 2026070406 |
| `updated_at` | TEXT | no | '' | - | added by 2026070406 |

### `response_actions`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `action_id` | TEXT | no | - | PK | - |
| `requested_at` | TEXT | no | - | - | - |
| `completed_at` | TEXT | no | - | - | - |
| `action_type` | TEXT | no | - | - | e.g. firewall.block_ip, process.kill |
| `target` | TEXT | no | - | - | - |
| `status` | TEXT | no | - | - | e.g. denied |
| `success` | INTEGER | no | - | - | 0/1 |
| `output` | TEXT | no | - | - | - |
| `error` | TEXT | no | - | - | - |
| `requested_by` | TEXT | no | - | - | role or actor |
| `before_json` | TEXT | no | '{}' | - | added by 2026070407 |
| `after_json` | TEXT | no | '{}' | - | added by 2026070407 |

### `disabled_startup_items`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `disable_id` | TEXT | no | - | PK | - |
| `source_type` | TEXT | no | - | - | - |
| `source` | TEXT | no | - | - | - |
| `item_name` | TEXT | no | - | - | - |
| `original_value` | TEXT | no | - | - | - |
| `backup_path` | TEXT | no | '' | - | - |
| `disabled_at` | TEXT | no | - | - | - |
| `disabled_by` | TEXT | no | - | - | - |
| `restored_at` | TEXT | yes | NULL | - | - |

### `audit_log`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `audit_id` | TEXT | no | - | PK | - |
| `occurred_at` | TEXT | no | - | - | - |
| `actor` | TEXT | no | - | - | - |
| `action` | TEXT | no | - | - | e.g. authentication.login |
| `entity_type` | TEXT | no | - | - | - |
| `entity_id` | TEXT | no | - | - | - |
| `success` | INTEGER | no | - | - | - |
| `detail_json` | TEXT | no | - | - | - |

### `system_settings`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `setting_key` | TEXT | no | - | PK | - |
| `setting_value` | TEXT | no | - | - | - |
| `value_type` | TEXT | no | 'string' | - | - |
| `updated_at` | TEXT | no | - | - | - |

### `ip_blocks`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `ip_address` | TEXT | no | - | PK | - |
| `display_name` | TEXT | no | - | - | - |
| `blocked_at` | TEXT | no | - | - | - |

### `telemetry_processes`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `process_id` | INTEGER | no | - | - | - |
| `name` | TEXT | no | - | - | - |
| `executable_path` | TEXT | no | - | - | - |
| `memory_mb` | REAL | no | - | - | - |
| `private_memory_mb` | REAL | no | - | - | - |
| `cpu_percent` | REAL | no | - | - | - |
| `handle_count` | INTEGER | no | - | - | - |
| `thread_count` | INTEGER | no | - | - | - |
| `connection_count` | INTEGER | no | - | - | - |
| `started_at` | TEXT | yes | NULL | - | - |
| `parent_process_id` | INTEGER | no | 0 | - | added by 2026070402 |
| `parent_process_name` | TEXT | no | '' | - | added by 2026070402 |
| `command_line` | TEXT | no | '' | - | added by 2026070402; may contain secrets typed on command lines |

### `telemetry_network`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `protocol` | TEXT | no | - | - | - |
| `local_address` | TEXT | no | - | - | - |
| `local_port` | INTEGER | no | - | - | - |
| `remote_address` | TEXT | no | - | - | - |
| `remote_port` | INTEGER | no | - | - | - |
| `state` | TEXT | no | - | - | - |
| `process_id` | INTEGER | no | - | - | - |
| `process_name` | TEXT | no | - | - | - |
| `process_path` | TEXT | no | - | - | - |

### `telemetry_startup`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `name` | TEXT | no | - | - | - |
| `command` | TEXT | no | - | - | - |
| `source` | TEXT | no | - | - | - |

### `telemetry_scheduled_tasks`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `name` | TEXT | no | - | - | - |
| `task_path` | TEXT | no | - | - | - |
| `state` | TEXT | no | - | - | - |
| `enabled` | INTEGER | no | - | - | - |
| `author` | TEXT | no | - | - | - |
| `command` | TEXT | no | - | - | - |
| `arguments` | TEXT | no | - | - | - |
| `trigger_summary` | TEXT | no | - | - | - |

### `telemetry_services`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `name` | TEXT | no | - | - | - |
| `display_name` | TEXT | no | - | - | - |
| `state` | TEXT | no | - | - | - |
| `start_mode` | TEXT | no | - | - | - |
| `executable_path` | TEXT | no | - | - | - |
| `process_id` | INTEGER | no | - | - | - |
| `account` | TEXT | no | - | - | - |

### `telemetry_defender`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `service_enabled` | INTEGER | no | - | - | - |
| `antivirus_enabled` | INTEGER | no | - | - | - |
| `realtime_enabled` | INTEGER | no | - | - | - |
| `network_inspection_enabled` | INTEGER | no | - | - | - |
| `quick_scan_age` | INTEGER | yes | NULL | - | - |
| `full_scan_age` | INTEGER | yes | NULL | - | - |
| `signature_updated_at` | TEXT | yes | NULL | - | - |
| `signature_version` | TEXT | no | - | - | - |
| `message` | TEXT | no | - | - | - |

### `telemetry_firewall`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `profile_name` | TEXT | no | - | - | - |
| `enabled` | INTEGER | no | - | - | - |
| `default_inbound_action` | TEXT | no | - | - | - |
| `default_outbound_action` | TEXT | no | - | - | - |
| `notifications_disabled` | INTEGER | no | - | - | - |
| `available` | INTEGER | no | - | - | - |
| `message` | TEXT | no | - | - | - |

### `telemetry_ai_agents`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `name` | TEXT | no | - | - | - |
| `executable_path` | TEXT | no | - | - | - |
| `version` | TEXT | no | - | - | - |
| `publisher` | TEXT | no | - | - | - |
| `source` | TEXT | no | - | - | - |
| `is_running` | INTEGER | no | - | - | - |
| `process_id` | INTEGER | yes | NULL | - | - |

### `telemetry_suspicious_paths`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `telemetry_id` | INTEGER | no | autoinc | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `path` | TEXT | no | - | - | - |
| `source_type` | TEXT | no | - | - | - |
| `source_name` | TEXT | no | - | - | - |
| `reason` | TEXT | no | - | - | - |

### `agent_registry`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `agent_id` | INTEGER | no | autoinc | PK | - |
| `executable_path` | TEXT | no | - | UNIQUE | - |
| `display_name` | TEXT | no | '' | - | - |
| `trust_state` | TEXT | no | - | - | trusted / unknown / blocked ('authorized' rewritten to 'trusted' by 2026070408) |
| `publisher` | TEXT | no | '' | - | - |
| `executable_hash` | TEXT | no | '' | - | - |
| `first_seen_at` | TEXT | no | - | - | - |
| `last_seen_at` | TEXT | no | - | - | - |
| `metadata_json` | TEXT | no | '{}' | - | - |
| `agent_key` | TEXT | no | '' | - | added by 2026070408 |
| `is_running` | INTEGER | no | 0 | - | added by 2026070408 |
| `process_id` | INTEGER | yes | NULL | - | added by 2026070408 |
| `network_connection_count` | INTEGER | no | 0 | - | added by 2026070408 |
| `distinct_remote_address_count` | INTEGER | no | 0 | - | added by 2026070408 |
| `network_last_seen` | TEXT | yes | NULL | - | added by 2026070408 |
| `risk_score` | INTEGER | no | 0 | - | added by 2026070408 |
| `risk_reason` | TEXT | no | '' | - | added by 2026070408 |
| `network_authorized` | INTEGER | no | 0 | - | added by 2026070408 |
| `can_enforce_path` | INTEGER | no | 1 | - | added by 2026070408 |

### `agent_activity`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `activity_id` | INTEGER | no | autoinc | PK | - |
| `agent_id` | INTEGER | yes | NULL | FK agent_registry(agent_id) ON DELETE SET NULL | - |
| `executable_path` | TEXT | no | - | - | - |
| `occurred_at` | TEXT | no | - | - | - |
| `activity_type` | TEXT | no | - | - | - |
| `detail_json` | TEXT | no | '{}' | - | - |

### `agent_catalog`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `agent_key` | TEXT | no | - | PK | - |
| `display_name` | TEXT | no | - | - | - |
| `vendor` | TEXT | no | - | - | - |
| `identity_markers_json` | TEXT | no | - | - | - |
| `trusted_path_markers_json` | TEXT | no | - | - | - |
| `shared_host` | INTEGER | no | 0 | - | - |
| `enabled` | INTEGER | no | 1 | - | - |

### `agent_egress_rules`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `rule_id` | TEXT | no | - | PK | - |
| `agent_key` | TEXT | no | - | - | - |
| `executable_path` | TEXT | no | - | UNIQUE | - |
| `display_name` | TEXT | no | - | - | - |
| `direction` | TEXT | no | 'Outbound' | - | - |
| `action` | TEXT | no | 'Block' | - | - |
| `created_at` | TEXT | no | - | - | - |
| `created_by` | TEXT | no | 'Administrator' | - | - |

### `mcp_tool_events`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `event_id` | TEXT | no | - | PK | - |
| `timestamp` | TEXT | no | - | - | - |
| `agent_key` | TEXT | no | - | - | - |
| `server_name` | TEXT | no | - | - | - |
| `tool_name` | TEXT | no | - | - | - |
| `arguments_json` | TEXT | no | - | - | full tool arguments (up to 100,000 chars) are stored |
| `result_summary` | TEXT | no | '' | - | - |
| `risk_score` | INTEGER | no | - | - | - |
| `severity` | TEXT | no | - | - | - |
| `verdict` | TEXT | no | - | - | Allow / Warn / Block |
| `policy_reason` | TEXT | no | - | - | - |
| `process_id` | INTEGER | yes | - | - | - |
| `client_host` | TEXT | no | '127.0.0.1' | - | - |

### `device_integrity_inventory`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `entity_type` | TEXT | no | - | PK (with entity_key) | - |
| `entity_key` | TEXT | no | - | PK (with entity_type) | - |
| `fingerprint` | TEXT | no | - | - | - |
| `payload_json` | TEXT | no | - | - | - |
| `first_seen_at` | TEXT | no | - | - | - |
| `last_seen_at` | TEXT | no | - | - | - |

### `device_integrity_events`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `event_id` | TEXT | no | - | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `entity_type` | TEXT | no | - | - | - |
| `entity_key` | TEXT | no | - | - | - |
| `change_type` | TEXT | no | - | - | CHECK in ('added','changed','removed') |
| `before_json` | TEXT | no | - | - | - |
| `after_json` | TEXT | no | - | - | - |
| `explanation` | TEXT | no | - | - | - |

### `device_integrity_findings`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `finding_id` | TEXT | no | - | PK | - |
| `source_event_id` | TEXT | no | - | UNIQUE; FK device_integrity_events(event_id) ON DELETE CASCADE | - |
| `observed_at` | TEXT | no | - | - | - |
| `severity` | TEXT | no | - | - | - |
| `risk_score` | INTEGER | no | - | - | - |
| `entity_type` | TEXT | no | - | - | - |
| `entity_key` | TEXT | no | - | - | - |
| `change_type` | TEXT | no | - | - | - |
| `title` | TEXT | no | - | - | - |
| `explanation` | TEXT | no | - | - | - |
| `status` | TEXT | no | 'open' | - | CHECK in ('open','expected','suppressed','resolved') |
| `resolution_note` | TEXT | no | '' | - | - |
| `resolved_at` | TEXT | yes | NULL | - | - |
| `resolved_by` | TEXT | no | '' | - | - |

### `codegate_submissions`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `submission_id` | TEXT | no | - | PK | - |
| `evaluated_at` | TEXT | no | - | - | - |
| `actor` | TEXT | no | - | - | - |
| `source` | TEXT | no | - | - | - |
| `revision` | TEXT | no | - | - | - |
| `import_path` | TEXT | no | - | - | - |
| `verdict` | TEXT | no | - | - | CHECK in ('allow','warn','block','needs_review','not_evaluated') |
| `risk_score` | INTEGER | no | - | - | - |
| `file_count` | INTEGER | no | - | - | - |
| `content_sha256` | TEXT | no | - | - | - |

### `codegate_findings`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `finding_id` | TEXT | no | - | PK | - |
| `submission_id` | TEXT | no | - | FK codegate_submissions ON DELETE CASCADE | - |
| `rule_id` | TEXT | no | - | - | - |
| `severity` | TEXT | no | - | - | - |
| `risk_score` | INTEGER | no | - | - | - |
| `file_path` | TEXT | no | - | - | - |
| `evidence` | TEXT | no | - | - | redacted evidence |
| `explanation` | TEXT | no | - | - | - |

### `codegate_git_pushes`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `audit_id` | TEXT | no | - | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `actor` | TEXT | no | - | - | - |
| `repository_path` | TEXT | no | - | - | - |
| `repository_name` | TEXT | no | - | - | - |
| `ref_name` | TEXT | no | - | - | - |
| `branch` | TEXT | no | - | - | - |
| `old_revision` | TEXT | no | - | - | - |
| `new_revision` | TEXT | no | - | - | - |
| `submission_id` | TEXT | no | - | FK codegate_submissions ON DELETE CASCADE | - |
| `verdict` | TEXT | no | - | - | - |
| `risk_score` | INTEGER | no | - | - | - |

### `codegate_git_push_files`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `audit_id` | TEXT | no | - | PK (with file_path); FK codegate_git_pushes ON DELETE CASCADE | - |
| `file_path` | TEXT | no | - | PK (with audit_id) | - |
| `ordinal` | INTEGER | no | - | - | - |

### `codegate_offline_bundles`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `bundle_id` | TEXT | no | - | PK | - |
| `imported_at` | TEXT | no | - | - | - |
| `component` | TEXT | no | - | - | - |
| `bundle_type` | TEXT | no | - | - | - |
| `name` | TEXT | no | - | - | - |
| `version` | TEXT | no | - | - | - |
| `schema_version` | TEXT | no | - | - | - |
| `generated_at` | TEXT | no | - | - | - |
| `source` | TEXT | no | - | - | - |
| `sha256` | TEXT | no | - | UNIQUE | - |
| `signature` | TEXT | no | - | - | stored text only, not verified |
| `verified` | INTEGER | no | - | - | always written as 1 |
| `status` | TEXT | no | - | - | imported / active |
| `message` | TEXT | no | - | - | - |
| `imported_by` | TEXT | no | - | - | - |

### `codegate_active_rules`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `rule_id` | TEXT | no | - | PK | - |
| `bundle_id` | TEXT | no | - | - | no FK to codegate_offline_bundles |
| `name` | TEXT | no | - | - | - |
| `severity` | TEXT | no | - | - | - |
| `risk_score` | INTEGER | no | - | - | - |
| `pattern` | TEXT | no | - | - | regular expression |
| `explanation` | TEXT | no | - | - | - |
| `enabled` | INTEGER | no | 1 | - | - |
| `created_at` | TEXT | no | - | - | - |

### `mobile_devices`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `device_id` | TEXT | no | - | PK | - |
| `display_name` | TEXT | no | - | - | - |
| `platform` | TEXT | no | - | - | - |
| `manufacturer` | TEXT | no | - | - | - |
| `model` | TEXT | no | - | - | - |
| `os_version` | TEXT | no | - | - | - |
| `app_version` | TEXT | no | - | - | - |
| `status` | TEXT | no | - | - | CHECK in ('trusted','unknown','blocked') |
| `token_hash` | TEXT | no | - | UNIQUE | SHA-256 of device token |
| `first_seen_at` | TEXT | no | - | - | - |
| `last_seen_at` | TEXT | no | - | - | - |
| `last_heartbeat_at` | TEXT | yes | NULL | - | - |
| `risk_score` | INTEGER | no | - | - | - |
| `risk_reason` | TEXT | no | - | - | - |

### `mobile_pairing_sessions`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `pairing_id` | TEXT | no | - | PK | - |
| `code_hash` | TEXT | no | - | UNIQUE | SHA-256 of 6-digit code |
| `created_at` | TEXT | no | - | - | - |
| `expires_at` | TEXT | no | - | - | - |
| `status` | TEXT | no | - | - | CHECK in ('active','used','expired','revoked') |
| `created_by` | TEXT | no | - | - | - |
| `used_by_device_id` | TEXT | yes | NULL | FK mobile_devices(device_id) | - |
| `used_at` | TEXT | yes | NULL | - | - |

### `mobile_app_inventory`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `device_id` | TEXT | no | - | PK (with package_name); FK mobile_devices ON DELETE CASCADE | - |
| `package_name` | TEXT | no | - | PK (with device_id) | - |
| `app_name` | TEXT | no | - | - | - |
| `version_name` | TEXT | no | - | - | - |
| `version_code` | INTEGER | no | - | - | - |
| `installer_package` | TEXT | no | - | - | - |
| `system_app` | INTEGER | no | - | - | - |
| `sideloaded` | INTEGER | no | - | - | - |
| `requested_permissions_json` | TEXT | no | - | - | - |
| `first_install_time` | TEXT | no | - | - | - |
| `last_update_time` | TEXT | no | - | - | - |
| `sha256` | TEXT | no | - | - | - |
| `observed_at` | TEXT | no | - | - | - |

### `mobile_security_findings`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `finding_id` | TEXT | no | - | PK | - |
| `device_id` | TEXT | no | - | FK mobile_devices ON DELETE CASCADE | - |
| `observed_at` | TEXT | no | - | - | - |
| `severity` | TEXT | no | - | - | CHECK in ('info','low','medium','high','critical') |
| `risk_score` | INTEGER | no | - | - | - |
| `category` | TEXT | no | - | - | - |
| `title` | TEXT | no | - | - | - |
| `detail` | TEXT | no | - | - | - |
| `entity_type` | TEXT | no | - | - | - |
| `entity_id` | TEXT | no | - | - | - |
| `status` | TEXT | no | - | - | - |

### `mobile_network_events`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `event_id` | TEXT | no | - | PK | - |
| `device_id` | TEXT | no | - | FK mobile_devices ON DELETE CASCADE | - |
| `observed_at` | TEXT | no | - | - | - |
| `protocol` | TEXT | no | - | - | - |
| `destination_host` | TEXT | no | - | - | - |
| `destination_ip` | TEXT | no | - | - | - |
| `destination_port` | INTEGER | no | - | - | - |
| `app_package` | TEXT | no | - | - | - |
| `verdict` | TEXT | no | - | - | - |
| `risk_score` | INTEGER | no | - | - | - |

### `mobile_policy`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `policy_id` | TEXT | no | - | PK | - |
| `require_vpn` | INTEGER | no | - | seed 0 | - |
| `alert_on_sideloaded_apps` | INTEGER | no | - | seed 1 | - |
| `alert_on_developer_mode` | INTEGER | no | - | seed 1 | - |
| `risky_permission_threshold` | INTEGER | no | - | seed 12 | - |
| `blocked_packages_json` | TEXT | no | - | seed '[]' | - |
| `updated_at` | TEXT | no | - | - | - |
| `updated_by` | TEXT | no | - | - | seed 'system' |

### `app_activity_inventory`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `app_id` | TEXT | no | - | PK | - |
| `name` | TEXT | no | - | - | - |
| `publisher` | TEXT | no | - | - | - |
| `version` | TEXT | no | - | - | - |
| `install_location` | TEXT | no | - | - | - |
| `first_seen_at` | TEXT | no | - | - | - |
| `last_seen_installed_at` | TEXT | no | - | - | - |
| `last_seen_running_at` | TEXT | yes | NULL | - | - |
| `last_network_activity_at` | TEXT | yes | NULL | - | - |
| `observed_run_count` | INTEGER | no | - | - | - |
| `observed_network_count` | INTEGER | no | - | - | - |
| `is_currently_running` | INTEGER | no | - | - | - |
| `current_process_count` | INTEGER | no | - | - | - |
| `current_network_connection_count` | INTEGER | no | - | - | - |
| `auto_start` | INTEGER | no | - | - | - |
| `recommendation` | TEXT | no | - | - | e.g. review-unused, unused-but-active |
| `risk_score` | INTEGER | no | - | - | - |
| `risk_reason` | TEXT | no | - | - | - |

### `app_activity_observations`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `observation_id` | TEXT | no | - | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `app_id` | TEXT | no | - | FK app_activity_inventory ON DELETE CASCADE | - |
| `is_running` | INTEGER | no | - | - | - |
| `process_count` | INTEGER | no | - | - | - |
| `network_connection_count` | INTEGER | no | - | - | - |
| `auto_start` | INTEGER | no | - | - | - |

### `malware_defender_detections`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `detection_id` | TEXT | no | - | PK | - |
| `detected_at` | TEXT | no | - | - | - |
| `threat_name` | TEXT | no | - | - | - |
| `severity` | TEXT | no | - | - | - |
| `action` | TEXT | no | - | - | - |
| `resource` | TEXT | no | - | - | - |
| `status` | TEXT | no | - | - | - |
| `source` | TEXT | no | - | - | - |
| `last_seen_at` | TEXT | no | - | - | - |

### `malware_file_observations`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `observation_id` | TEXT | no | - | PK | - |
| `observed_at` | TEXT | no | - | - | - |
| `path` | TEXT | no | - | - | - |
| `sha256` | TEXT | no | - | - | - |
| `source_type` | TEXT | no | - | - | - |
| `source_name` | TEXT | no | - | - | - |
| `reputation` | TEXT | no | - | - | - |
| `risk_score` | INTEGER | no | - | - | - |
| `reason` | TEXT | no | - | - | - |

### `protection_scheduler_tasks`
| Column | Type | Null | Default | Key | Notes |
|---|---|---|---|---|---|
| `task_key` | TEXT | no | - | PK | - |
| `display_name` | TEXT | no | - | - | - |
| `enabled` | INTEGER | no | - | - | - |
| `interval_seconds` | INTEGER | no | - | - | - |
| `last_started_at` | TEXT | yes | NULL | - | - |
| `last_completed_at` | TEXT | yes | NULL | - | - |
| `next_run_at` | TEXT | yes | NULL | - | - |
| `last_success` | INTEGER | no | 0 | - | - |
| `last_status` | TEXT | no | 'pending' | - | - |
| `last_message` | TEXT | no | '' | - | - |
| `success_count` | INTEGER | no | 0 | - | - |
| `failure_count` | INTEGER | no | 0 | - | - |
| `updated_at` | TEXT | no | - | - | - |

## 4. Relations
State what the schema declares. Whether SQLite enforces them is confirmed only against a live database; the connection string sets `ForeignKeys = true` (`Database/SqliteConnectionFactory.cs:47`) and a test checks the ATT&CK mapping key (`tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:616`).
| From | To | Kind | Declared in |
|---|---|---|---|
| `mitre_mappings.rule_id` | `detection_rules.rule_id` | many-to-one, ON DELETE CASCADE | `InitialSchemaMigration.cs:105-107` |
| `detection_findings.rule_id` | `detection_rules.rule_id` | many-to-one, ON DELETE CASCADE | `MitreCoverageMigration.cs` |
| `agent_activity.agent_id` | `agent_registry.agent_id` | many-to-one, ON DELETE SET NULL | `InitialSchemaMigration.cs:147-148` |
| `device_integrity_findings.source_event_id` | `device_integrity_events.event_id` | one-to-one (UNIQUE), ON DELETE CASCADE | `ProtectionFindingsCodeGateMigration.cs` |
| `codegate_findings.submission_id` | `codegate_submissions.submission_id` | many-to-one, ON DELETE CASCADE | `ProtectionFindingsCodeGateMigration.cs` |
| `codegate_git_pushes.submission_id` | `codegate_submissions.submission_id` | many-to-one, ON DELETE CASCADE | `CodeGateGitTraceabilityMigration.cs` |
| `codegate_git_push_files.audit_id` | `codegate_git_pushes.audit_id` | many-to-one, ON DELETE CASCADE | `CodeGateGitTraceabilityMigration.cs` |
| `mobile_pairing_sessions.used_by_device_id` | `mobile_devices.device_id` | many-to-one, no action | `MobileBridgeMigration.cs` |
| `mobile_app_inventory.device_id` | `mobile_devices.device_id` | many-to-one, ON DELETE CASCADE | `MobileBridgeMigration.cs` |
| `mobile_security_findings.device_id` | `mobile_devices.device_id` | many-to-one, ON DELETE CASCADE | `MobileBridgeMigration.cs` |
| `mobile_network_events.device_id` | `mobile_devices.device_id` | many-to-one, ON DELETE CASCADE | `MobileBridgeMigration.cs` |
| `app_activity_observations.app_id` | `app_activity_inventory.app_id` | many-to-one, ON DELETE CASCADE | `AppActivityMalwareGuardMigration.cs` |
Not declared (by design or omission): `mitre_mappings.technique_id` to `mitre_techniques` (mappings such as T1562.001 and T1552 exist without catalogue rows), `codegate_active_rules.bundle_id` to `codegate_offline_bundles`, `agent_registry.agent_key` to `agent_catalog`, `agent_egress_rules.agent_key` to `agent_catalog`.

## 5. Migrations and seed data
Mechanism: each class implements `IDatabaseMigration` (`Version`, `Name`, `Sql`); all 18 are registered by hand in `app/Program.cs:77-94`; `DatabaseMigrationRunner.Migrate` (`Database/Migrations/DatabaseMigrationRunner.cs:9-43`) sets `journal_mode=WAL` and `foreign_keys=ON`, creates `schema_migrations`, and applies unapplied versions in ascending order, each in its own transaction. It runs before the web host starts and before every CLI switch (`app/Program.cs:189`, `:233`). There are no down-migrations. SQL is idempotent in places (`IF NOT EXISTS`, `INSERT OR IGNORE`, `ON CONFLICT`) but several `ALTER TABLE ... ADD COLUMN` statements are not, so a migration must never be re-run outside the runner.

| Version | Name | Adds |
|---|---|---|
| 2026070401 | initial_security_platform_schema | security_events, telemetry_processes/network/startup, detection_rules, threat_indicators, mitre_mappings, response_actions, agent_registry, agent_activity, audit_log, system_settings, ip_blocks; 3 rules, 3 mappings, 2 settings |
| 2026070402 | normalized_windows_telemetry | telemetry_scheduled_tasks/services/defender/firewall/ai_agents/suspicious_paths; 3 process columns |
| 2026070403 | unified_detection_rules | `category`, `risk_weight`; upserts 9 rules; disables RS-NET-001; rewrites their mappings |
| 2026070404 | remove_legacy_detection_mapping | deletes RS-NET-001 mapping |
| 2026070405 | mitre_attack_coverage_and_events | mitre_techniques (14 rows), detection_findings, `mapping_type` |
| 2026070406 | threat_intelligence_enrichment | threat_indicators description/tags/updated_at |
| 2026070407 | controlled_response_engine | response before/after JSON, event review columns, disabled_startup_items |
| 2026070408 | ai_agent_governance | agent_registry columns, agent_catalog (10 rows), rules RS-AGENT-BLOCK-001 and RS-AGENT-NET-001 |
| 2026070409 | agent_catalog_path_safety | catalogue updates only |
| 2026070701 | device_integrity_baselines_and_events | device_integrity_inventory, device_integrity_events |
| 2026071601 | mobile_bridge_foundation | six mobile tables; default mobile_policy row |
| 2026071801 | app_activity_and_malware_guard | app_activity_inventory/observations, malware_defender_detections, malware_file_observations |
| 2026072001 | device_integrity_findings_and_codegate_audit | device_integrity_findings, codegate_submissions, codegate_findings |
| 2026072002 | codegate_git_push_traceability | codegate_git_pushes, codegate_git_push_files |
| 2026072003 | codegate_offline_bundle_imports | codegate_offline_bundles |
| 2026081001 | protection_scheduler | protection_scheduler_tasks |
| 2026092701 | agent_governance_expansion | 5 more catalogue rows, rule RS-AGENT-CHILD-001, agent_egress_rules, codegate_active_rules |
| 2026092702 | mcp_governance | mcp_tool_events, rule RS-AGENT-MCP-001 |

Seed counts (counted from the SQL): 14 `detection_rules` (RS-PROC-001, RS-PERSIST-001, RS-NET-001 [disabled], RS-EXEC-001, RS-PROC-002, RS-NET-002, RS-PERSIST-002, RS-NET-003, RS-DEFENSE-001, RS-DEFENSE-002, RS-AGENT-BLOCK-001, RS-AGENT-NET-001, RS-AGENT-CHILD-001, RS-AGENT-MCP-001); 14 `mitre_techniques`; 15 `agent_catalog` rows; 1 `mobile_policy` row; `system_settings` seeds `schema.version` (value `2026070401`, not updated by later migrations) and `product.name`. The settings `legacy_json_import.completed` is added by the importer. Adding a migration: create the class, give it a larger version, register it in `app/Program.cs`, add a test; never edit a released migration (`Database/Migrations/IDatabaseMigration.cs`).

## 6. Retention and sensitive data
| Data | Retention in code | Sensitivity |
|---|---|---|
| `telemetry_*` (9 tables) | Deleted after `Database:TelemetryRetentionDays` (default 7) on each persisted snapshot (`Database/TelemetryRepository.cs:195-215`) | Process command lines, paths and remote addresses |
| `security_events`, `detection_findings` | Kept until an Administrator purge, which deletes all rows (`Database/EventRepository.cs:175-205`) | Host behaviour, paths |
| `audit_log`, `response_actions`, `agent_activity`, `mcp_tool_events`, `device_integrity_*`, `codegate_*`, `mobile_*`, `app_activity_*`, `malware_*` | No automatic deletion found | Actor names, file paths, MCP tool arguments (up to 100,000 characters, stored verbatim), pairing and token hashes (SHA-256 only), redacted CodeGate evidence |
| Structured log files | Files whose last write is older than `StructuredLogging:RetentionDays` (7) are removed at service start only (`Logs/StructuredLogService.cs:120-138`) | Same as above |
| Backups | Operator managed; evidence-export script deletes old export folders by `RetentionDays` (`scripts/Invoke-RoamSentinelEvidenceExport.ps1`) | Full database copy; `manifest.json` records machine name |
Read access: the SQLite file and logs are plain files protected only by Windows file permissions; no application code sets ACLs (no `Set-Acl`/`icacls` in `scripts/`, `Core/`, `Database/`). The settings rows written by `POST /api/settings/{key}` are not read by any runtime code.

## Open questions
- To be confirmed by owner: Should `audit_log`, `response_actions` and other history tables get a retention policy?
- To be confirmed by owner: Is the 209 MB database in the source tree `data/` still needed, and should it move to `D:\data\RoamSentinel\`?
- To be confirmed by owner: Should `mitre_mappings.technique_id` and `codegate_active_rules.bundle_id` get foreign keys?

## Sources
- Code: `Database/Migrations/*.cs` (20 files: 18 migrations, runner, interface), `Database/SqliteConnectionFactory.cs`, `Database/BackupExportService.cs`, `Database/LegacyDataImporter.cs`, `Database/TelemetryRepository.cs`, `Database/EventRepository.cs`, `Database/SystemSettingsRepository.cs`, `Core/RuntimePathService.cs`, `Logs/StructuredLogService.cs`, `app/Program.cs`.
- Existing documents absorbed: previous `docs/DATABASE.md` (storage, migration procedure, audit contract, legacy import, retention settings; its "initial migration creates" table list and the default `data/roamsentinel.db` location were stale and are corrected here), `docs/TELEMETRY_ENGINE.md`, `docs/MITRE_ATTACK_MAPPING.md`, `docs/PASS11_LOGGING_AND_AUDIT.md`.
