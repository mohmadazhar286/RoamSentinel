# Test Plan — RoamSentinel

| | |
|---|---|
| App | RoamSentinel (`RoamSentinel`) |
| Document | Test Plan · pack item 5 · format v1 |
| App version | 0.21.0 (`VERSION`, `RoamSentinel.csproj:7`) |
| Branch | main (`.git/HEAD`) |
| Last verified against code | 2026-11-17 |
| Status | Reviewed 2026-11-17 |
| Owner | To be confirmed by owner |

## 1. Purpose and scope
This plan describes how RoamSentinel is verified: the automated xUnit suite, the front-end syntax check, and the release gate scripts. It maps each automated test to a stable ID (TC-001..TC-096) and to the requirement areas in `SRS.md`. It also lists what is not tested.

The tests were counted from the source in this review. They were not executed (the brief forbids running the app, and no run was made). The last recorded results are older than this version; see section 6.

## 2. Test levels and tooling
| Level | Tool | Command | Status |
|---|---|---|---|
| Unit and component | xUnit 2.9.3, Microsoft.NET.Test.Sdk 17.14.1, coverlet 6.0.4 | `dotnet test .\RoamSentinel.slnx` | Implemented |
| Endpoint contract | `Microsoft.AspNetCore.Mvc.Testing` 10.0.0 (in-process host) | same command (`EndpointContractTests.cs`) | Implemented |
| Front-end syntax | Node | `node --check .\public\app.js` (from `TESTING.md`) | Implemented (manual) |
| Release gate | PowerShell | `scripts\Invoke-RoamSentinelReleaseGate.ps1`, `Invoke-RoamSentinelStagingGate.ps1` | Implemented (manual) |
| Offline VM readiness | PowerShell | `scripts\Test-OfflineVmReadiness.ps1`, `Invoke-OfflineVmReleaseRehearsal.ps1`, `Test-PublishOutput.ps1` | Implemented (manual) |
| UI end-to-end, load, penetration | none | none | Planned (no tooling found) |

The test project is `tests/RoamSentinel.Tests` (13 test files). Tests use temporary SQLite files and in-process hosts; they do not need a running service.

## 3. Inventory
13 files, 94 `[Fact]` and 2 `[Theory]` methods = 96 methods. The two theories carry 8 and 4 `InlineData` rows, so 106 cases execute per run (94 + 8 + 4).

### Per-file summary
| File | Methods | TC range | Area |
|---|---|---|---|
| `AgentGovernanceServiceTests.cs` | 11 | TC-001..TC-011 | FR-AGT, FR-MCP |
| `AppActivityMalwareGuardTests.cs` | 3 | TC-012..TC-014 | FR-APP, FR-MAL |
| `ConsoleParityAndModuleTests.cs` | 12 | TC-015..TC-026 | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS |
| `DatabaseMigrationTests.cs` | 31 | TC-027..TC-057 | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH |
| `DetectionEngineTests.cs` | 8 | TC-058..TC-065 | FR-DET |
| `EndpointContractTests.cs` | 10 | TC-066..TC-075 | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP |
| `MobileBridgeTests.cs` | 1 | TC-076..TC-076 | FR-MOB |
| `PlatformConfigurationTests.cs` | 2 | TC-077..TC-078 | FR-CFG |
| `RuntimePathServiceTests.cs` | 3 | TC-079..TC-081 | FR-CFG |
| `SecurityHardeningTests.cs` | 5 | TC-082..TC-086 | FR-AUTH, FR-RESP, NFR-SEC, FR-LOG |
| `TelemetryCollectorTests.cs` | 3 | TC-087..TC-089 | FR-TEL, FR-DI |
| `ThreatIntelProviderTests.cs` | 4 | TC-090..TC-093 | FR-TI |
| `ThreatIntelServiceTests.cs` | 3 | TC-094..TC-096 | FR-TI |

## 4. Test cases
One test case per test method, numbered in file order (alphabetical by file, then by line). Requirement areas refer to the ID families in `SRS.md`.

| TC | Test method | Requirement area | Source |
|---|---|---|---|
| TC-001 | `TrustedAgentFromTrustedPath_HasLowRisk` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:11` |
| TC-002 | `UnknownAgentFromTemporaryPath_HasHighRisk` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:29` |
| TC-003 | `BlockedRunningAgent_IsCritical` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:44` |
| TC-004 | `UnusualAgentNetworkActivity_IsHighRisk` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:58` |
| TC-005 | `AuthorizeAndUnblock_PreserveRegistryHistory` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:80` |
| TC-006 | `ClaudeCode_FromTrustedNpmPath_HasLowRisk` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:94` |
| TC-007 | `Antigravity_FromTrustedGeminiPath_HasLowRisk` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:112` |
| TC-008 | `McpGovernance_DestructiveCommand_Blocks` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:242` |
| TC-009 | `McpGovernance_SensitiveCredentials_Warns` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:262` |
| TC-010 | `McpGovernance_SystemLocation_Blocks` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:281` |
| TC-011 | `McpGovernance_SafeTool_Allows` | FR-AGT, FR-MCP | `tests/RoamSentinel.Tests/AgentGovernanceServiceTests.cs:300` |
| TC-012 | `AppActivityRepository_FlagsUnusedButActiveApp` | FR-APP, FR-MAL | `tests/RoamSentinel.Tests/AppActivityMalwareGuardTests.cs:18` |
| TC-013 | `AppActivityService_AllowsDuplicateExecutablePaths` | FR-APP, FR-MAL | `tests/RoamSentinel.Tests/AppActivityMalwareGuardTests.cs:62` |
| TC-014 | `MalwareGuard_ImportsDefenderHistoryAndHashesSuspiciousFile` | FR-APP, FR-MAL | `tests/RoamSentinel.Tests/AppActivityMalwareGuardTests.cs:97` |
| TC-015 | `Themes_DefineReadableForegroundAndBackgroundContrast` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:22` |
| TC-016 | `RsConsole_HostsTheSameDashboardRouteAsBrowserConsole` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:49` |
| TC-017 | `CodeGateAuditView_ExposesFilteredCsvExportsInSharedConsole` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:81` |
| TC-018 | `MobileBridgeView_ExposesOperatorPairingWorkflow` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:113` |
| TC-019 | `ProductModules_RegisterRequiredFoundations` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:135` |
| TC-020 | `ModuleExperienceManifest_IsolatesModuleWorkspaces` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:167` |
| TC-021 | `CodeGate_EvaluatesLocalContentWithDeterministicVerdicts` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:217` |
| TC-022 | `CodeGate_BlocksSophosLikeStagingDeploymentRisks` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:243` |
| TC-023 | `OfflineVmProfile_IncludesReadinessScriptHooksAndRunbook` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:283` |
| TC-024 | `PublishValidation_EnforcesAgentOnlyAndCodeGateVmProfiles` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:342` |
| TC-025 | `EvidenceExportScript_CreatesManifestAndAppliesRetention` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:376` |
| TC-026 | `CodeGateGitHookPolicyReviewScript_ValidatesInstalledPolicy` | FR-UI, FR-CG, FR-MOB, FR-MOD, FR-OPS | `tests/RoamSentinel.Tests/ConsoleParityAndModuleTests.cs:434` |
| TC-027 | `Migrate_CreatesRequiredSchemaAndIsIdempotent` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:20` |
| TC-028 | `AgentEgressRule_UpsertAndRemove_ProducesAuditLogEntry` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:65` |
| TC-029 | `McpTelemetryRepository_RecordAndSummary_CalculatesAndAudits` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:102` |
| TC-030 | `McpGovernanceService_AssessAndRecord_EnforcesPolicyAndEmitsAlerts` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:146` |
| TC-031 | `EventWrite_ProducesAuditLogEntry` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:206` |
| TC-032 | `AgentPolicyWrite_ProducesAuditAndActivityEntries` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:229` |
| TC-033 | `AgentRegistry_PreservesFirstSeenAndTracksRiskAndNetwork` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:248` |
| TC-034 | `AgentRegistry_EmptyObservationMarksMissingAgentStopped` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:303` |
| TC-035 | `IpBlockWrite_ProducesAuditLogEntry` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:341` |
| TC-036 | `SystemSettingWrite_IsWhitelistedParameterizedAndAudited` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:360` |
| TC-037 | `ResponseActionWrite_ProducesAuditLogEntry` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:385` |
| TC-038 | `ResponseActionLog_ReturnsNewestFirstWithOutcomeEvidence` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:420` |
| TC-039 | `AlertDisposition_PersistsReviewStateAndAudit` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:467` |
| TC-040 | `TelemetrySnapshot_PersistsEveryNormalizedDomainAndAudit` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:497` |
| TC-041 | `DetectionRuleStateChange_IsPersistedAndAudited` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:566` |
| TC-042 | `SeededDetectionRules_HaveValidRiskAndMitreMappings` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:587` |
| TC-043 | `DatabaseLayer_EnforcesMitreMappingForeignKey` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:616` |
| TC-044 | `BackupExport_CreatesRestorableArchiveAndAuditEntry` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:633` |
| TC-045 | `DeviceIntegrityRepository_BaselinesThenEmitsExplainableChanges` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:685` |
| TC-046 | `DeviceIntegrityFindings_ProjectChangesAndPersistStatus` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:707` |
| TC-047 | `CodeGatePathScan_RecordsSubmissionAndRedactsSecretEvidence` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:735` |
| TC-048 | `CodeGateGitPushAudit_RecordsRepositoryBranchAndFiles` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:766` |
| TC-049 | `CodeGateOfflineBundleImport_ValidatesHashAndRecordsFreshness` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:809` |
| TC-050 | `CodeGateActiveRule_SaveAndGetAndAudit_WorksCorrectly` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:847` |
| TC-051 | `CodeGateOfflineBundleImport_WithRulesActivatesAndExecutesInScan` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:884` |
| TC-052 | `CodeGateOfflineBundleImport_RejectsInvalidRegexPattern` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:946` |
| TC-053 | `BackupRestore_ValidatesIntegrityAndReplacesDatabase` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:984` |
| TC-054 | `BackupRestore_RejectsTamperedDatabase` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:1015` |
| TC-055 | `MitreFindings_PersistHostTimeSeverityAndTechnique` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:1034` |
| TC-056 | `LocalIocWrite_FeedsDetectionAndIsAudited` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:1095` |
| TC-057 | `ProtectionSchedulerRepository_TracksStatusAndAudit` | FR-DB, FR-DET, FR-AGT, FR-BKP, FR-CG, FR-DI, FR-TI, FR-SCH | `tests/RoamSentinel.Tests/DatabaseMigrationTests.cs:1134` |
| TC-058 | `Evaluate_DetectsRequiredBehaviorsWithMitreMappings` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:10` |
| TC-059 | `Evaluate_DisabledRuleDoesNotProduceFinding` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:42` |
| TC-060 | `AssessProcess_AccumulatesMatchedRuleWeights` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:61` |
| TC-061 | `Evaluate_AuthorizedAgentSuppressesUntrustedAgentRule` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:84` |
| TC-062 | `Evaluate_DetectsBlockedAndUnusualNetworkAgents` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:99` |
| TC-063 | `Evaluate_DetectsAgentSpawningSuspiciousChildProcess` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:151` |
| TC-064 | `Evaluate_DetectsAgentChildProcessDefenseImpairment` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:201` |
| TC-065 | `Evaluate_UsesConfiguredRiskScoreBoundaries (Theory, 8 rows)` | FR-DET | `tests/RoamSentinel.Tests/DetectionEngineTests.cs:249` |
| TC-066 | `ReadContractsRemainAvailableAndWritesRequireAuthentication` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:51` |
| TC-067 | `SchedulerExperienceEndpointMapsTasksToModules` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:114` |
| TC-068 | `AuthenticatedDryRunActionPreservesContractWithoutExecuting` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:139` |
| TC-069 | `AuthenticatedCodeGateScanReturnsBlockVerdict` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:165` |
| TC-070 | `AuthenticatedMcpToolCallEvaluatesAndReturnsBlock` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:195` |
| TC-071 | `PersonalProtectionProfileDescribesMinimalLocalControls` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:227` |
| TC-072 | `ModuleExperienceManifestDefinesIsolatedWorkspaces` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:248` |
| TC-073 | `CodeGateCsvReportsRequireAnalystAndReturnCsv` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:283` |
| TC-074 | `CodeGateDetailEndpointsReturnPersistedEvidence` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:328` |
| TC-075 | `MobileBridgePairingRequiresAdministratorAndEnrollsDevice` | FR-AUTH, FR-RESP, FR-CG, FR-MOB, FR-SCH, FR-MOD, FR-MCP | `tests/RoamSentinel.Tests/EndpointContractTests.cs:389` |
| TC-076 | `MobileBridge_EnrollsDeviceAndStoresTelemetry` | FR-MOB | `tests/RoamSentinel.Tests/MobileBridgeTests.cs:18` |
| TC-077 | `Load_UsesSafeDefaultsWhenSectionsAreMissing` | FR-CFG | `tests/RoamSentinel.Tests/PlatformConfigurationTests.cs:9` |
| TC-078 | `Load_RejectsNonLoopbackBinding` | FR-CFG | `tests/RoamSentinel.Tests/PlatformConfigurationTests.cs:24` |
| TC-079 | `ResolvesSeparatedApplicationAndProgramDataPaths` | FR-CFG | `tests/RoamSentinel.Tests/RuntimePathServiceTests.cs:13` |
| TC-080 | `AbsoluteConfiguredPathRemainsAbsolute` | FR-CFG | `tests/RoamSentinel.Tests/RuntimePathServiceTests.cs:38` |
| TC-081 | `DpapiSecretStore_RoundTripsWithoutWritingPlaintext` | FR-CFG | `tests/RoamSentinel.Tests/RuntimePathServiceTests.cs:49` |
| TC-082 | `Login_CreatesAdministratorSessionAndValidatesCsrf` | FR-AUTH, FR-RESP, NFR-SEC, FR-LOG | `tests/RoamSentinel.Tests/SecurityHardeningTests.cs:21` |
| TC-083 | `Login_RejectsInvalidTokenAndAuditsFailure` | FR-AUTH, FR-RESP, NFR-SEC, FR-LOG | `tests/RoamSentinel.Tests/SecurityHardeningTests.cs:58` |
| TC-084 | `PowerShellRunner_RejectsUnsafeParameterMetadata` | FR-AUTH, FR-RESP, NFR-SEC, FR-LOG | `tests/RoamSentinel.Tests/SecurityHardeningTests.cs:82` |
| TC-085 | `InputValidator_RejectsRelativePathsAndControlCharacters` | FR-AUTH, FR-RESP, NFR-SEC, FR-LOG | `tests/RoamSentinel.Tests/SecurityHardeningTests.cs:98` |
| TC-086 | `StructuredLogger_CreatesAllRequiredJsonLogFiles` | FR-AUTH, FR-RESP, NFR-SEC, FR-LOG | `tests/RoamSentinel.Tests/SecurityHardeningTests.cs:107` |
| TC-087 | `FindSuspiciousPaths_NormalizesEvidenceWithoutRiskScoring` | FR-TEL, FR-DI | `tests/RoamSentinel.Tests/TelemetryCollectorTests.cs:10` |
| TC-088 | `DeviceIntegrityInventory_NormalizesWindowsObservations` | FR-TEL, FR-DI | `tests/RoamSentinel.Tests/TelemetryCollectorTests.cs:47` |
| TC-089 | `DeviceIntegrityInventory_ReturnsCollectionErrorSafely` | FR-TEL, FR-DI | `tests/RoamSentinel.Tests/TelemetryCollectorTests.cs:155` |
| TC-090 | `VirusTotal_UsesV3ResourceAndParsesAnalysisStats` | FR-TI | `tests/RoamSentinel.Tests/ThreatIntelProviderTests.cs:12` |
| TC-091 | `AbuseIpDb_UsesV2CheckAndParsesConfidence` | FR-TI | `tests/RoamSentinel.Tests/ThreatIntelProviderTests.cs:42` |
| TC-092 | `AlienVaultOtx_UsesIndicatorEndpointAndPulseCount` | FR-TI | `tests/RoamSentinel.Tests/ThreatIntelProviderTests.cs:70` |
| TC-093 | `Misp_UsesRestSearchAndParsesIdsAttributes` | FR-TI | `tests/RoamSentinel.Tests/ThreatIntelProviderTests.cs:97` |
| TC-094 | `EnrichAsync_NormalizesAndReusesProviderCache` | FR-TI | `tests/RoamSentinel.Tests/ThreatIntelServiceTests.cs:10` |
| TC-095 | `EnrichAsync_RejectsMalformedIndicators (Theory, 4 rows)` | FR-TI | `tests/RoamSentinel.Tests/ThreatIntelServiceTests.cs:34` |
| TC-096 | `EnrichAsync_ContinuesWhenOneProviderFails` | FR-TI | `tests/RoamSentinel.Tests/ThreatIntelServiceTests.cs:48` |

## 5. Coverage by requirement area
| Area | Covered by | Gap |
|---|---|---|
| Authentication, CSRF | TC-066, TC-082, TC-083 | No test for session expiry, cookie flags, or login throttling (none exists, R-03) |
| Configuration | TC-077..TC-081 | Per-key validation of provider URLs is not tested |
| Telemetry | TC-040, TC-087 | Live collectors need a real Windows host; only normalisation is tested |
| Detection | TC-058..TC-065, TC-031, TC-039, TC-041..TC-043, TC-055 | RS-AGENT-MCP-001 is never evaluated by the engine, so no engine test exists for it |
| Response | TC-068, TC-084, TC-035, TC-037, TC-038 | Only the dry-run path is exercised; real firewall, kill and Defender actions are untested (R-04, R-16) |
| Agent and MCP governance | TC-001..TC-011, TC-028..TC-030, TC-032..TC-034, TC-070 | Egress block through the real firewall is untested |
| Threat intelligence | TC-090..TC-096, TC-056 | Provider tests use fakes; no live provider check |
| Device Integrity | TC-045, TC-046, TC-088, TC-089 | None noted |
| CodeGate | TC-017, TC-021..TC-023, TC-026, TC-047..TC-052, TC-069, TC-073, TC-074 | Bundle signature is never verified, so there is nothing to test (R-05) |
| MobileBridge | TC-018, TC-075, TC-076 | No test of pairing-code expiry, attempts, heartbeat, inventory or findings routes (R-14) |
| Scheduler, app activity, malware, modules | TC-012..TC-014, TC-019, TC-020, TC-057, TC-067, TC-071, TC-072 | Scheduler loop timing is untested |
| Data, backup, logging | TC-027, TC-036, TC-044, TC-053, TC-054, TC-086 | No test of `-wal`/`-shm` handling on restore (R-06), log retention, or purge scope (R-13) |
| UI | TC-015, TC-016, TC-023..TC-025 | No browser test of `public/app.js` behaviour; XSS escaping not tested (R-20) |
| DevHub | none | FR-DEV-001 has no test (R-07) |
| CLI switches | none | `--export-backup`, `--restore-backup`, `--codegate-*`, `--scheduler-status` have no direct test |
| Installer and service scripts | TC-023..TC-026 (offline profile, publish, evidence export, hook policy) | `Install-RoamSentinelService.ps1` and `Uninstall-RoamSentinelService.ps1` have no test |

## 6. Last known results
| Source | Result | Date | Remark |
|---|---|---|---|
| `tests/RoamSentinel.Tests/TestResults/readiness.trx` | 87 of 87 passed | 2026-08-08 | Older than 0.21.0; stale |
| `tests/RoamSentinel.Tests/TestResults/scheduler-readiness.trx` | 88 of 88 passed | created 2026-08-10 (file modified 2026-08-09) | Stale |
| This review | Not run | 2026-11-17 | Counting only |

To be confirmed by owner: the current pass rate at version 0.21.0 (run `dotnet test .\RoamSentinel.slnx` and record the result here). The old docs (`TESTING.md`, `INSTALLER_READINESS.md`) quote counts and versions (0.20.0-preview) that no longer match the code.

## 7. Entry and exit criteria
Entry: solution builds with the .NET 10 SDK on Windows. Exit for a release (from `scripts/Invoke-RoamSentinelReleaseGate.ps1:3-17` and `TESTING.md`): clean working tree, VERSION/csproj/CHANGELOG in step, a JavaScript syntax check of `public/app.js` (the script runs `node -c`, line 116), a Release build, all unit tests pass (`dotnet test`, line 137), a CodeGate scan of the published artifacts, and a release package; `-Deploy` installs to the live service. Publish output is validated by `Test-PublishOutput.ps1`. To be confirmed by owner: whether a coverage threshold applies (coverlet is referenced but no threshold was found).

## 8. Risks and open points
- Tests that depend on PowerShell scripts (TC-023..TC-026) need a Windows host with PowerShell and are not portable.
- Security-relevant behaviours with no test: unauthenticated reads of 12 routes are asserted as intended (TC-066), so changing Q-01 will require changing that test.

## Open questions
- To be confirmed by owner: Who runs the suite and how often, and where are results kept (the `TestResults` folder is git-ignored)?
- To be confirmed by owner: Is a browser-level test of the dashboard wanted (Planned)?
- To be confirmed by owner: Should CLI switches and the service installer get tests?

## Sources
- Code: `tests/RoamSentinel.Tests/*.cs` (13 files), `tests/RoamSentinel.Tests/RoamSentinel.Tests.csproj`, `scripts/Invoke-RoamSentinelReleaseGate.ps1`, `scripts/Test-PublishOutput.ps1`.
- Results: `tests/RoamSentinel.Tests/TestResults/readiness.trx`, `scheduler-readiness.trx`.
- Existing documents absorbed: root `TESTING.md`, `docs/INSTALLER_READINESS.md`, `docs/OFFLINE_VM_RELEASE_CHECKLIST.md`.
