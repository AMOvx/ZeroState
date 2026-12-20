using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace ZeroState.Core
{
    public sealed class HardwareSummary
    {
        [JsonPropertyName("form_factor")] public string FormFactor { get; set; } = "Unknown";
        [JsonPropertyName("on_ac_power")] public bool OnAcPower { get; set; } = true;
        [JsonPropertyName("battery_percent")] public int? BatteryPercent { get; set; }
        [JsonPropertyName("topology_kind")] public string TopologyKind { get; set; } = "Unknown";
        [JsonPropertyName("logical_core_count")] public int LogicalCoreCount { get; set; }
        [JsonPropertyName("physical_core_count")] public int PhysicalCoreCount { get; set; }
        [JsonPropertyName("p_core_logical_count")] public int PCoreLogicalCount { get; set; }
        [JsonPropertyName("e_core_logical_count")] public int ECoreLogicalCount { get; set; }
        [JsonPropertyName("l3_cache_group_count")] public int L3CacheGroupCount { get; set; }
        [JsonPropertyName("quarantine_cpu_set_ids")] public List<uint> QuarantineCpuSetIds { get; set; } = new();
        [JsonPropertyName("recommended_power_mode")] public string RecommendedPowerMode { get; set; } = "Auto";
        [JsonPropertyName("explanation")] public string Explanation { get; set; } = "";
    }

    public sealed class ProcessAuditEntry
    {
        [JsonPropertyName("pid")] public uint Pid { get; set; }
        [JsonPropertyName("parent_pid")] public uint ParentPid { get; set; }
        [JsonPropertyName("exe_name")] public string ExeName { get; set; } = "";
        [JsonPropertyName("full_path")] public string? FullPath { get; set; }
        [JsonPropertyName("bucket")] public string Bucket { get; set; } = "Protected";
        [JsonPropertyName("reason")] public string Reason { get; set; } = "";
        [JsonPropertyName("signer")] public string? Signer { get; set; }
        [JsonPropertyName("is_ppl")] public bool IsPpl { get; set; }
        [JsonPropertyName("vram_heavy_flag")] public bool VramHeavyFlag { get; set; }
        [JsonPropertyName("working_set_mb")] public ulong WorkingSetMb { get; set; }

        public string VramBadge => VramHeavyFlag ? "VRAM" : "";
    }

    public sealed class StaticShieldEntry
    {
        [JsonPropertyName("category")] public string Category { get; set; } = "";
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("source_game")] public string SourceGame { get; set; } = "";
        [JsonPropertyName("detail")] public string Detail { get; set; } = "";
    }

    public sealed class DryRunReport
    {
        [JsonPropertyName("scan_duration_ms")] public ulong ScanDurationMs { get; set; }
        [JsonPropertyName("target_hint")] public string? TargetHint { get; set; }
        [JsonPropertyName("total_processes")] public int TotalProcesses { get; set; }
        [JsonPropertyName("protected_count")] public int ProtectedCount { get; set; }
        [JsonPropertyName("throttle_count")] public int ThrottleCount { get; set; }
        [JsonPropertyName("freeze_count")] public int FreezeCount { get; set; }
        [JsonPropertyName("estimated_reclaimable_ram_mb")] public ulong EstimatedReclaimableRamMb { get; set; }
        [JsonPropertyName("vram_heavy_candidates")] public List<string> VramHeavyCandidates { get; set; } = new();
        [JsonPropertyName("anticheat_hard_safe_active")] public bool AntiCheatHardSafeActive { get; set; }
        [JsonPropertyName("active_anticheats_detected")] public List<string> ActiveAntiCheatsDetected { get; set; } = new();
        [JsonPropertyName("static_shields")] public List<StaticShieldEntry> StaticShields { get; set; } = new();
        [JsonPropertyName("entries")] public List<ProcessAuditEntry> Entries { get; set; } = new();
    }

    public sealed class GameShieldManifest
    {
        [JsonPropertyName("install_root")] public string InstallRoot { get; set; } = "";
        [JsonPropertyName("detected_store")] public string DetectedStore { get; set; } = "Standalone";
        [JsonPropertyName("detected_engine")] public string DetectedEngine { get; set; } = "";
        [JsonPropertyName("anticheat_risk")] public string AntiCheatRisk { get; set; } = "NoneDetected";
        [JsonPropertyName("safety_posture")] public string SafetyPosture { get; set; } = "StandardSafe";
        [JsonPropertyName("detected_anticheats")] public List<string> DetectedAntiCheats { get; set; } = new();
        [JsonPropertyName("shielded_executables")] public List<string> ShieldedExecutables { get; set; } = new();
        [JsonPropertyName("shielded_drivers")] public List<string> ShieldedDrivers { get; set; } = new();
        [JsonPropertyName("shielded_services")] public List<string> ShieldedServices { get; set; } = new();
        [JsonPropertyName("shielded_signers")] public List<string> ShieldedSigners { get; set; } = new();
        [JsonPropertyName("shielded_dll_indicators")] public List<string> ShieldedDllIndicators { get; set; } = new();
        [JsonPropertyName("discovered_launcher_stubs")] public List<string> DiscoveredLauncherStubs { get; set; } = new();
        [JsonPropertyName("analysis_steps")] public List<string> AnalysisSteps { get; set; } = new();
        [JsonPropertyName("files_scanned")] public int FilesScanned { get; set; }
        [JsonPropertyName("executables_found")] public int ExecutablesFound { get; set; }
        [JsonPropertyName("drivers_found")] public int DriversFound { get; set; }
        [JsonPropertyName("analysis_duration_ms")] public ulong AnalysisDurationMs { get; set; }
        [JsonPropertyName("analyzed_at_unix")] public ulong AnalyzedAtUnix { get; set; }
    }

    public sealed class GameProfile
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("display_name")] public string DisplayName { get; set; } = "";
        [JsonPropertyName("exe_path")] public string? ExePath { get; set; }
        [JsonPropertyName("exe_name")] public string ExeName { get; set; } = "";
        [JsonPropertyName("launcher_stubs")] public List<string> LauncherStubs { get; set; } = new();
        [JsonPropertyName("tier")] public string Tier { get; set; } = "Aggressive";
        [JsonPropertyName("power_mode")] public string PowerMode { get; set; } = "Auto";
        [JsonPropertyName("vram_mode")] public string VramMode { get; set; } = "SafePauseOnly";
        [JsonPropertyName("keep_alive_apps")] public List<string> KeepAliveApps { get; set; } = new();
        [JsonPropertyName("suppress_wifi_scan")] public bool SuppressWifiScan { get; set; } = true;
        [JsonPropertyName("suppress_dwm_effects")] public bool SuppressDwmEffects { get; set; } = true;
        [JsonPropertyName("precision_timer")] public bool PrecisionTimer { get; set; } = true;
        [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
        [JsonPropertyName("shield")] public GameShieldManifest? Shield { get; set; }

        public string StubSummary => LauncherStubs.Count > 0 ? string.Join(", ", LauncherStubs) : "Direct launch";
    }

    public sealed class FolderWatchRule
    {
        [JsonPropertyName("directory")] public string Directory { get; set; } = "";
        [JsonPropertyName("default_tier")] public string DefaultTier { get; set; } = "Aggressive";
        [JsonPropertyName("power_mode")] public string PowerMode { get; set; } = "Auto";
        [JsonPropertyName("vram_mode")] public string VramMode { get; set; } = "SafePauseOnly";
        [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
    }

    public sealed class ProfileStore
    {
        [JsonPropertyName("schema_version")] public uint SchemaVersion { get; set; } = 2;
        [JsonPropertyName("global_keep_alive_apps")] public List<string> GlobalKeepAliveApps { get; set; } = new();
        [JsonPropertyName("never_throttle_apps")] public List<string> NeverThrottleApps { get; set; } = new();
        [JsonPropertyName("profiles")] public List<GameProfile> Profiles { get; set; } = new();
        [JsonPropertyName("watched_folders")] public List<FolderWatchRule> WatchedFolders { get; set; } = new();
    }

    public sealed class ConfigPresetInfo
    {
        [JsonPropertyName("game_id")] public string GameId { get; set; } = "";
        [JsonPropertyName("game_name")] public string GameName { get; set; } = "";
        [JsonPropertyName("config_path")] public string ConfigPath { get; set; } = "";
        [JsonPropertyName("config_found")] public bool ConfigFound { get; set; }
        [JsonPropertyName("backup_exists")] public bool BackupExists { get; set; }
        [JsonPropertyName("expected_gain_note")] public string ExpectedGainNote { get; set; } = "";
    }

    public sealed class SessionReport
    {
        [JsonPropertyName("target_name")] public string TargetName { get; set; } = "";
        [JsonPropertyName("target_exe")] public string TargetExe { get; set; } = "";
        [JsonPropertyName("tier")] public string Tier { get; set; } = "";
        [JsonPropertyName("duration_secs")] public ulong DurationSecs { get; set; }
        [JsonPropertyName("ram_available_before_mb")] public ulong RamBeforeMb { get; set; }
        [JsonPropertyName("ram_available_after_arm_mb")] public ulong RamAfterMb { get; set; }
        [JsonPropertyName("ram_reclaimed_mb")] public ulong RamReclaimedMb { get; set; }
        [JsonPropertyName("vram_reclaimed_mb")] public ulong VramReclaimedMb { get; set; }
        [JsonPropertyName("mid_session_standby_purges")] public uint MidSessionStandbyPurges { get; set; }
        [JsonPropertyName("hard_page_faults_per_sec_avg")] public double HardPageFaultsPerSecAvg { get; set; }
        [JsonPropertyName("background_cpu_percent_before")] public double BackgroundCpuPercentBefore { get; set; }
        [JsonPropertyName("background_cpu_percent_during")] public double BackgroundCpuPercentDuring { get; set; }
        [JsonPropertyName("actual_timer_resolution_ms")] public double ActualTimerResolutionMs { get; set; }
        [JsonPropertyName("thermal_guard_triggered")] public bool ThermalGuardTriggered { get; set; }
        [JsonPropertyName("peak_cpu_temp_c")] public float? PeakCpuTempC { get; set; }
        [JsonPropertyName("peak_gpu_temp_c")] public float? PeakGpuTempC { get; set; }
        [JsonPropertyName("bottleneck_verdict")] public string BottleneckVerdict { get; set; } = "";
        [JsonPropertyName("frozen_process_count")] public int FrozenCount { get; set; }
        [JsonPropertyName("throttled_process_count")] public int ThrottledCount { get; set; }
        [JsonPropertyName("paused_service_count")] public int PausedServiceCount { get; set; }
        [JsonPropertyName("wfp_active")] public bool WfpActive { get; set; }
        [JsonPropertyName("wifi_scan_suppressed")] public bool WifiScanSuppressed { get; set; }
        [JsonPropertyName("precision_timer_active")] public bool PrecisionTimerActive { get; set; }
        [JsonPropertyName("anticheat_hard_safe_active")] public bool AntiCheatHardSafeActive { get; set; }
        [JsonPropertyName("vram_actions_taken")] public List<string> VramActionsTaken { get; set; } = new();
        [JsonPropertyName("bottleneck_advice")] public List<string> BottleneckAdvice { get; set; } = new();
    }

    public sealed class DaemonStatusPayload
    {
        [JsonPropertyName("state")] public string State { get; set; } = "Idle";
        [JsonPropertyName("active_target")] public string? ActiveTarget { get; set; }
        [JsonPropertyName("active_tier")] public string? ActiveTier { get; set; }
        [JsonPropertyName("ram_freed_mb")] public ulong RamFreedMb { get; set; }
        [JsonPropertyName("frozen_process_count")] public int FrozenProcessCount { get; set; }
        [JsonPropertyName("wfp_rule_count")] public int WfpRuleCount { get; set; }
        [JsonPropertyName("live_process_count")] public int LiveProcessCount { get; set; }
        [JsonPropertyName("paused_service_count")] public int PausedServiceCount { get; set; }
    }

    public sealed class LiveHardwareTelemetry
    {
        [JsonPropertyName("cpu_usage_percent")] public double CpuUsagePercent { get; set; }
        [JsonPropertyName("cpu_temp_c")] public float? CpuTempC { get; set; }
        [JsonPropertyName("ram_used_mb")] public ulong RamUsedMb { get; set; }
        [JsonPropertyName("ram_total_mb")] public ulong RamTotalMb { get; set; }
        [JsonPropertyName("ram_available_mb")] public ulong RamAvailableMb { get; set; }
        [JsonPropertyName("ram_load_percent")] public uint RamLoadPercent { get; set; }
        [JsonPropertyName("live_process_count")] public int LiveProcessCount { get; set; }
        [JsonPropertyName("gpu_name")] public string? GpuName { get; set; }
        [JsonPropertyName("gpu_usage_percent")] public uint? GpuUsagePercent { get; set; }
        [JsonPropertyName("gpu_mem_ctrl_percent")] public uint? GpuMemCtrlPercent { get; set; }
        [JsonPropertyName("gpu_power_watts")] public float? GpuPowerWatts { get; set; }
        [JsonPropertyName("gpu_power_limit_watts")] public float? GpuPowerLimitWatts { get; set; }
        [JsonPropertyName("gpu_temp_c")] public float? GpuTempC { get; set; }
        [JsonPropertyName("gpu_clock_mhz")] public uint? GpuClockMhz { get; set; }
        [JsonPropertyName("gpu_mem_clock_mhz")] public uint? GpuMemClockMhz { get; set; }
        [JsonPropertyName("vram_used_mb")] public ulong? VramUsedMb { get; set; }
        [JsonPropertyName("vram_total_mb")] public ulong? VramTotalMb { get; set; }
        [JsonPropertyName("on_ac_power")] public bool OnAcPower { get; set; } = true;
        [JsonPropertyName("battery_percent")] public int? BatteryPercent { get; set; }
        [JsonPropertyName("sensor_source")] public string SensorSource { get; set; } = "";
    }

    public sealed class HealthCheckItem
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("category")] public string Category { get; set; } = "";
        [JsonPropertyName("title")] public string Title { get; set; } = "";
        [JsonPropertyName("status")] public string Status { get; set; } = "Info";
        [JsonPropertyName("value")] public string Value { get; set; } = "";
        [JsonPropertyName("detail")] public string Detail { get; set; } = "";
        [JsonPropertyName("recommendation")] public string? Recommendation { get; set; }
    }

    public sealed class CacheFolderSummary
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("path")] public string Path { get; set; } = "";
        [JsonPropertyName("exists")] public bool Exists { get; set; }
        [JsonPropertyName("size_mb")] public ulong SizeMb { get; set; }
        [JsonPropertyName("file_count")] public int FileCount { get; set; }
    }

    public sealed class PcDiagnosticsReport
    {
        [JsonPropertyName("scan_duration_ms")] public ulong ScanDurationMs { get; set; }
        [JsonPropertyName("ok_count")] public int OkCount { get; set; }
        [JsonPropertyName("info_count")] public int InfoCount { get; set; }
        [JsonPropertyName("warning_count")] public int WarningCount { get; set; }
        [JsonPropertyName("critical_count")] public int CriticalCount { get; set; }
        [JsonPropertyName("checks")] public List<HealthCheckItem> Checks { get; set; } = new();
        [JsonPropertyName("caches")] public List<CacheFolderSummary> Caches { get; set; } = new();
        [JsonPropertyName("total_cleanable_cache_mb")] public ulong TotalCleanableCacheMb { get; set; }
        [JsonPropertyName("plain_text_summary")] public string PlainTextSummary { get; set; } = "";
    }

    public sealed class CacheCleanReport
    {
        [JsonPropertyName("freed_mb")] public ulong FreedMb { get; set; }
        [JsonPropertyName("files_deleted")] public int FilesDeleted { get; set; }
        [JsonPropertyName("skipped_locked")] public int SkippedLocked { get; set; }
        [JsonPropertyName("duration_ms")] public ulong DurationMs { get; set; }
        [JsonPropertyName("per_cache_notes")] public List<string> PerCacheNotes { get; set; } = new();
    }

    public sealed class WindowsErrorEntry
    {
        [JsonPropertyName("category")] public string Category { get; set; } = "";
        [JsonPropertyName("severity")] public string Severity { get; set; } = "Warning";
        [JsonPropertyName("provider")] public string Provider { get; set; } = "";
        [JsonPropertyName("event_id")] public uint EventId { get; set; }
        [JsonPropertyName("count")] public int Count { get; set; }
        [JsonPropertyName("latest_utc")] public string LatestUtc { get; set; } = "";
        [JsonPropertyName("headline")] public string Headline { get; set; } = "";
        [JsonPropertyName("detail")] public string Detail { get; set; } = "";
        [JsonPropertyName("advice")] public string Advice { get; set; } = "";
    }

    public sealed class WindowsErrorsReport
    {
        [JsonPropertyName("scan_duration_ms")] public ulong ScanDurationMs { get; set; }
        [JsonPropertyName("lookback_days")] public uint LookbackDays { get; set; }
        [JsonPropertyName("total_events_matched")] public int TotalEventsMatched { get; set; }
        [JsonPropertyName("critical_groups")] public int CriticalGroups { get; set; }
        [JsonPropertyName("warning_groups")] public int WarningGroups { get; set; }
        [JsonPropertyName("entries")] public List<WindowsErrorEntry> Entries { get; set; } = new();
    }

    public sealed class LatencyProbeReport
    {
        [JsonPropertyName("duration_secs")] public uint DurationSecs { get; set; }
        [JsonPropertyName("sample_count")] public int SampleCount { get; set; }
        [JsonPropertyName("timer_resolution_ms")] public double TimerResolutionMs { get; set; }
        [JsonPropertyName("p50_jitter_us")] public double P50JitterUs { get; set; }
        [JsonPropertyName("p95_jitter_us")] public double P95JitterUs { get; set; }
        [JsonPropertyName("p99_jitter_us")] public double P99JitterUs { get; set; }
        [JsonPropertyName("max_jitter_us")] public double MaxJitterUs { get; set; }
        [JsonPropertyName("stalls_over_500us")] public int StallsOver500Us { get; set; }
        [JsonPropertyName("stalls_over_2000us")] public int StallsOver2000Us { get; set; }
        [JsonPropertyName("verdict")] public string Verdict { get; set; } = "";
        [JsonPropertyName("advice")] public string Advice { get; set; } = "";
    }

    public sealed class CleanReport
    {
        [JsonPropertyName("processes_before")] public int ProcessesBefore { get; set; }
        [JsonPropertyName("processes_after")] public int ProcessesAfter { get; set; }
        [JsonPropertyName("services_stopped")] public int ServicesStopped { get; set; }
        [JsonPropertyName("bloat_terminated")] public int BloatTerminated { get; set; }
        [JsonPropertyName("apps_trimmed")] public int AppsTrimmed { get; set; }
        [JsonPropertyName("ram_reclaimed_mb")] public ulong RamReclaimedMb { get; set; }
        [JsonPropertyName("ram_available_after_mb")] public ulong RamAvailableAfterMb { get; set; }
        [JsonPropertyName("ram_total_mb")] public ulong RamTotalMb { get; set; }
        [JsonPropertyName("duration_ms")] public ulong DurationMs { get; set; }
        [JsonPropertyName("anticheat_hard_safe_active")] public bool AntiCheatHardSafeActive { get; set; }
        [JsonPropertyName("notes")] public List<string> Notes { get; set; } = new();
    }
}
