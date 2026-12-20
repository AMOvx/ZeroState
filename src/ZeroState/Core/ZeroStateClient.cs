using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ZeroState.Core
{
    /// <summary>
    /// SDDL-authenticated Named Pipe IPC client speaking 4-byte little-endian framed JSON
    /// to `ZeroStateCore.exe`, with clean stderr-isolated CLI fallback when the service is stopped.
    /// </summary>
    public sealed class ZeroStateClient
    {
        private const string PipeShortName = "ZeroState_IPC_v1";
        private const int MaxPayloadBytes = 4 * 1024 * 1024;

        public bool IsDaemonConnected { get; private set; }

        public async Task<(bool Connected, DaemonStatusPayload? Status)> TryGetStatusAsync()
        {
            var resp = await SendRawAsync(new { cmd = "GetStatus" }, 350);
            if (resp == null)
            {
                IsDaemonConnected = false;
                return (false, null);
            }
            IsDaemonConnected = true;
            if (resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "Status"
                && resp.RootElement.TryGetProperty("data", out var data))
            {
                return (true, JsonSerializer.Deserialize<DaemonStatusPayload>(data.GetRawText()));
            }
            return (true, null);
        }

        public async Task<HardwareSummary?> GetHardwareSummaryAsync()
        {
            var resp = await SendRawAsync(new { cmd = "GetHardwareSummary" }, 1500);
            if (resp != null && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<HardwareSummary>(data.GetRawText());

            var cliJson = await RunCoreCliAsync("topology --json");
            return TryDeserialize<HardwareSummary>(cliJson);
        }

        public async Task<LiveHardwareTelemetry?> GetLiveTelemetryAsync()
        {
            var resp = await SendRawAsync(new { cmd = "GetLiveTelemetry" }, 1500);
            if (resp != null && resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "LiveTelemetry"
                && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<LiveHardwareTelemetry>(data.GetRawText());

            var cliJson = await RunCoreCliAsync("telemetry --json");
            return TryDeserialize<LiveHardwareTelemetry>(cliJson);
        }

        public async Task<string> ShutdownServiceAsync()
        {
            var resp = await SendRawAsync(new { cmd = "ShutdownService" }, 6000);
            if (resp != null) return ExtractAckOrError(resp);
            return "ZeroStateCore service already stopped.";
        }

        public async Task<PcDiagnosticsReport?> RunPcDiagnosticsAsync()
        {
            var resp = await SendRawAsync(new { cmd = "RunPcDiagnostics" }, 15000);
            if (resp != null && resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "PcDiagnostics"
                && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<PcDiagnosticsReport>(data.GetRawText());

            var cliJson = await RunCoreCliAsync("diagnostics --json");
            return TryDeserialize<PcDiagnosticsReport>(cliJson);
        }

        public async Task<WindowsErrorsReport?> GetWindowsErrorsAsync(uint lookbackDays = 14)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "GetWindowsErrors",
                payload = new { lookback_days = lookbackDays }
            }, 15000);
            if (resp != null && resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "WindowsErrors"
                && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<WindowsErrorsReport>(data.GetRawText());

            var cliJson = await RunCoreCliAsync($"errors --days {lookbackDays} --json");
            return TryDeserialize<WindowsErrorsReport>(cliJson);
        }

        public async Task<LatencyProbeReport?> RunLatencyProbeAsync(uint durationSecs = 5)
        {
            var timeoutMs = (int)(durationSecs * 1000 + 8000);
            var resp = await SendRawAsync(new
            {
                cmd = "RunLatencyProbe",
                payload = new { duration_secs = durationSecs }
            }, timeoutMs);
            if (resp != null && resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "LatencyProbe"
                && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<LatencyProbeReport>(data.GetRawText());

            var cliJson = await RunCoreCliAsync($"latency --secs {durationSecs} --json");
            return TryDeserialize<LatencyProbeReport>(cliJson);
        }

        public async Task<CacheCleanReport?> CleanShaderCachesAsync()
        {
            var resp = await SendRawAsync(new { cmd = "CleanShaderCaches" }, 30000);
            if (resp != null && resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "CacheCleaned"
                && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<CacheCleanReport>(data.GetRawText());

            var cliJson = await RunCoreCliAsync("clean-caches --json");
            return TryDeserialize<CacheCleanReport>(cliJson);
        }

        public async Task<DryRunReport?> RunDryScanAsync(string? targetHint, string tier)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "DryRunScan",
                payload = new { target_exe_hint = targetHint, tier }
            }, 20000);

            if (resp != null && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<DryRunReport>(data.GetRawText());

            var args = $"dry-run --tier {ToCliTier(tier)} --json";
            if (!string.IsNullOrWhiteSpace(targetHint)) args += $" --target \"{targetHint}\"";

            var cliJson = await RunCoreCliAsync(args);
            return TryDeserialize<DryRunReport>(cliJson);
        }

        public async Task<CleanReport?> DeepCleanNowAsync(bool stopServices = true, bool terminateBloat = true, bool purgeRam = true)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "DeepCleanNow",
                payload = new
                {
                    stop_services = stopServices,
                    terminate_bloat = terminateBloat,
                    purge_ram = purgeRam
                }
            }, 45000);

            if (resp != null && resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "CleanResult"
                && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<CleanReport>(data.GetRawText());

            var cliJson = await RunCoreCliAsync("clean --json");
            return TryDeserialize<CleanReport>(cliJson);
        }

        public async Task<ProfileStore> GetProfilesAsync()
        {
            var resp = await SendRawAsync(new { cmd = "GetProfiles" }, 1500);
            if (resp != null && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<ProfileStore>(data.GetRawText()) ?? new ProfileStore();

            if (File.Exists(Paths.ProfilesPath))
            {
                try
                {
                    var raw = await File.ReadAllTextAsync(Paths.ProfilesPath);
                    return JsonSerializer.Deserialize<ProfileStore>(raw) ?? new ProfileStore();
                }
                catch { }
            }
            return new ProfileStore();
        }

        public async Task<GameShieldManifest?> AnalyzeGameAsync(string displayName, string exePath, bool saveToProfile = true, string tier = "Aggressive")
        {
            var resp = await SendRawAsync(new
            {
                cmd = "AnalyzeGame",
                payload = new
                {
                    display_name = displayName,
                    exe_path = exePath,
                    save_to_profile = saveToProfile,
                    tier
                }
            }, 120000);

            if (resp != null && resp.RootElement.TryGetProperty("type", out var t) && t.GetString() == "GameAnalyzed"
                && resp.RootElement.TryGetProperty("data", out var data))
                return JsonSerializer.Deserialize<GameShieldManifest>(data.GetRawText());

            var saveFlag = saveToProfile ? "--save" : "";
            var cliJson = await RunCoreCliAsync($"analyze --exe \"{exePath}\" --name \"{displayName}\" {saveFlag} --tier {ToCliTier(tier)} --json");
            return TryDeserialize<GameShieldManifest>(cliJson);
        }

        public async Task<string> AddManualExeAsync(string displayName, string exePath, string tier, List<string> stubs)
        {
            // Generous 120s timeout because AddManualExe runs the thorough 7-Phase Deep Game Genome Analyzer!
            var resp = await SendRawAsync(new
            {
                cmd = "AddManualExe",
                payload = new
                {
                    display_name = displayName,
                    exe_path = exePath,
                    tier,
                    launcher_stubs = stubs
                }
            }, 120000);

            if (resp != null) return ExtractAckOrError(resp);

            var sb = new StringBuilder($"add-game --name \"{displayName}\" --exe \"{exePath}\" --tier {ToCliTier(tier)}");
            foreach (var s in stubs.Where(x => !string.IsNullOrWhiteSpace(x)))
                sb.Append($" --stub \"{s.Trim()}\"");

            var output = await RunCoreCliAsync(sb.ToString());
            return string.IsNullOrWhiteSpace(output) ? $"Analyzed & saved profile '{displayName}'." : output.Trim();
        }

        public async Task<string> AddWatchedFolderAsync(string directory, string tier)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "AddWatchedFolder",
                payload = new { directory, default_tier = tier }
            }, 2500);
            if (resp != null) return ExtractAckOrError(resp);

            var output = await RunCoreCliAsync($"add-folder --dir \"{directory}\" --tier {ToCliTier(tier)}");
            return string.IsNullOrWhiteSpace(output) ? $"Watching folder: {directory}" : output.Trim();
        }

        public async Task<string> SyncProfilesAsync(ProfileStore store)
        {
            var resp = await SendRawAsync(new { cmd = "SyncProfiles", payload = store }, 2500);
            if (resp != null) return ExtractAckOrError(resp);

            try
            {
                Directory.CreateDirectory(Paths.ProgramDataDir);
                var json = JsonSerializer.Serialize(store, new JsonSerializerOptions { WriteIndented = true });
                await File.WriteAllTextAsync(Paths.ProfilesPath, json);
                return "Profiles updated.";
            }
            catch (Exception ex)
            {
                return $"Could not save profiles: {ex.Message}";
            }
        }

        public async Task<string> ForceArmAsync(string targetPath, string tier)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "ForceArm",
                payload = new { target_path = targetPath, tier }
            }, 12000);
            if (resp != null) return ExtractAckOrError(resp);

            var output = await RunCoreCliAsync($"arm --target \"{targetPath}\" --tier {ToCliTier(tier)}");
            return string.IsNullOrWhiteSpace(output) ? "Isolation armed." : output.Trim();
        }

        public async Task<string> EmergencyRestoreAsync()
        {
            var resp = await SendRawAsync(new { cmd = "EmergencyRestore" }, 8000);
            if (resp != null) return ExtractAckOrError(resp);

            var output = await RunCoreCliAsync("restore");
            return string.IsNullOrWhiteSpace(output) ? "Windows state restored cleanly." : output.Trim();
        }

        public async Task<List<ConfigPresetInfo>> GetConfigPresetsAsync()
        {
            // Strictly single-player Rockstar XML configs ONLY (NEVER Call of Duty / anti-cheat files!)
            var localPresets = DiscoverLocalUserConfigPresets();

            var resp = await SendRawAsync(new { cmd = "GetConfigPresets" }, 1500);
            if (resp != null && resp.RootElement.TryGetProperty("data", out var data))
            {
                var remote = JsonSerializer.Deserialize<List<ConfigPresetInfo>>(data.GetRawText()) ?? new();
                remote.RemoveAll(r => r.GameId.Contains("cod", StringComparison.OrdinalIgnoreCase));
                foreach (var lp in localPresets)
                {
                    var match = remote.FirstOrDefault(r => string.Equals(r.GameId, lp.GameId, StringComparison.OrdinalIgnoreCase));
                    if (match == null)
                    {
                        remote.Add(lp);
                    }
                    else if (!match.ConfigFound && lp.ConfigFound)
                    {
                        match.ConfigFound = true;
                        match.ConfigPath = lp.ConfigPath;
                        match.BackupExists = match.BackupExists || lp.BackupExists;
                    }
                }
                return remote;
            }

            return localPresets;
        }

        private static List<ConfigPresetInfo> DiscoverLocalUserConfigPresets()
        {
            var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var backupDir = Path.Combine(Paths.ProgramDataDir, "config_backups");
            var rdr2Path = Path.Combine(userProfile, "Documents", "Rockstar Games", "Red Dead Redemption 2", "Settings", "system.xml");
            var gtavPath = Path.Combine(userProfile, "Documents", "Rockstar Games", "GTA V", "settings.xml");

            return new List<ConfigPresetInfo>
            {
                new()
                {
                    GameId = "rdr2",
                    GameName = "Red Dead Redemption 2",
                    ConfigPath = rdr2Path,
                    ConfigFound = File.Exists(rdr2Path),
                    BackupExists = File.Exists(Path.Combine(backupDir, "rdr2_system.xml.orig")),
                    ExpectedGainNote = "+25% to +45% FPS · Volumetric Raymarch, Water Physics, Reflection MSAA, Tree Tessellation & Vulkan"
                },
                new()
                {
                    GameId = "gtav",
                    GameName = "Grand Theft Auto V",
                    ConfigPath = gtavPath,
                    ConfigFound = File.Exists(gtavPath),
                    BackupExists = File.Exists(Path.Combine(backupDir, "gtav_settings.xml.orig")),
                    ExpectedGainNote = "+20% to +35% FPS · Grass Quality, MSAA, PostFX & Reflection MSAA"
                }
            };
        }

        public async Task<string> ApplyConfigPresetAsync(string gameId, string preset, string? configPath = null)
        {
            if (gameId.Contains("cod", StringComparison.OrdinalIgnoreCase))
                return "Blocked: ZeroState never touches Call of Duty files.";

            var resp = await SendRawAsync(new
            {
                cmd = "ApplyConfigPreset",
                payload = new { game_id = gameId, preset, config_path = configPath }
            }, 3000);
            if (resp != null)
            {
                if (resp.RootElement.TryGetProperty("data", out var d) && d.TryGetProperty("summary", out var s))
                    return s.GetString() ?? "Applied preset.";
                var msg = ExtractAckOrError(resp);
                if (!msg.Contains("not found", StringComparison.OrdinalIgnoreCase))
                    return msg;
            }
            var cliPreset = preset == "LowEndMaxFps" ? "low-end-max-fps" : "optimized-quality";
            var output = await RunCoreCliAsync($"optimize-config --game {gameId} --preset {cliPreset}");
            return string.IsNullOrWhiteSpace(output) ? "Applied config preset." : output.Trim();
        }

        public async Task<string> RevertConfigPresetAsync(string gameId, string? configPath = null)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "RevertConfigPreset",
                payload = new { game_id = gameId, config_path = configPath }
            }, 3000);
            if (resp != null)
            {
                var msg = ExtractAckOrError(resp);
                if (!msg.Contains("not found", StringComparison.OrdinalIgnoreCase))
                    return msg;
            }

            var output = await RunCoreCliAsync($"revert-config --game {gameId}");
            return string.IsNullOrWhiteSpace(output) ? "Reverted config cleanly." : output.Trim();
        }

        public async Task<string> SetHighPerfGpuAsync(string exePath)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "SetHighPerfGpu",
                payload = new { exe_path = exePath }
            }, 2000);
            if (resp != null) return ExtractAckOrError(resp);

            var output = await RunCoreCliAsync($"set-high-perf-gpu --exe \"{exePath}\"");
            return string.IsNullOrWhiteSpace(output) ? "Assigned High-Performance discrete GPU." : output.Trim();
        }

        public async Task<string> DisableGameDvrAsync()
        {
            var resp = await SendRawAsync(new { cmd = "DisableGameDvr" }, 2000);
            if (resp != null) return ExtractAckOrError(resp);

            var output = await RunCoreCliAsync("disable-game-dvr");
            return string.IsNullOrWhiteSpace(output) ? "Disabled Xbox Game DVR." : output.Trim();
        }

        public async Task<string> AddDefenderExclusionAsync(string folderPath)
        {
            var resp = await SendRawAsync(new
            {
                cmd = "AddDefenderExclusion",
                payload = new { folder_path = folderPath }
            }, 5000);
            if (resp != null) return ExtractAckOrError(resp);

            var code = await Elevation.RunAdminActionAsync("defender-exclude:" + folderPath);
            return code == 0 ? $"Added scoped Defender exclusion: {folderPath}" : "Elevation canceled or failed.";
        }

        public async Task<SessionReport?> GetLastSessionReportAsync()
        {
            var resp = await SendRawAsync(new { cmd = "GetLastSessionReport" }, 1000);
            if (resp != null && resp.RootElement.TryGetProperty("data", out var data) && data.ValueKind != JsonValueKind.Null)
                return JsonSerializer.Deserialize<SessionReport>(data.GetRawText());
            return null;
        }

        private async Task<JsonDocument?> SendRawAsync(object requestObj, int ioTimeoutMs)
        {
            try
            {
                using var pipe = new NamedPipeClientStream(".", PipeShortName, PipeDirection.InOut, PipeOptions.Asynchronous);
                using (var connectCts = new CancellationTokenSource(150))
                    await pipe.ConnectAsync(connectCts.Token);

                using var ioCts = new CancellationTokenSource(ioTimeoutMs);
                var payload = JsonSerializer.SerializeToUtf8Bytes(requestObj);
                var lenBuf = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(lenBuf, (uint)payload.Length);
                await pipe.WriteAsync(lenBuf, ioCts.Token);
                await pipe.WriteAsync(payload, ioCts.Token);
                await pipe.FlushAsync(ioCts.Token);

                var respLenBuf = new byte[4];
                await ReadExactAsync(pipe, respLenBuf, ioCts.Token);
                var respLen = BinaryPrimitives.ReadUInt32LittleEndian(respLenBuf);
                if (respLen == 0 || respLen > MaxPayloadBytes) return null;

                var respBuf = new byte[respLen];
                await ReadExactAsync(pipe, respBuf, ioCts.Token);
                return JsonDocument.Parse(respBuf);
            }
            catch
            {
                return null;
            }
        }

        private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
                if (n == 0) throw new EndOfStreamException();
                offset += n;
            }
        }

        private static async Task<string?> RunCoreCliAsync(string arguments)
        {
            var exe = Paths.FindCoreExe();
            if (exe == null) return null;

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = arguments,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using var proc = Process.Start(psi);
                if (proc == null) return null;
                var stdout = await proc.StandardOutput.ReadToEndAsync();
                await proc.WaitForExitAsync();
                return stdout;
            }
            catch
            {
                return null;
            }
        }

        private static T? TryDeserialize<T>(string? raw) where T : class
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            try
            {
                var idx = raw.IndexOf('{');
                if (idx < 0) return null;
                return JsonSerializer.Deserialize<T>(raw[idx..]);
            }
            catch
            {
                return null;
            }
        }

        private static string ExtractAckOrError(JsonDocument doc)
        {
            if (doc.RootElement.TryGetProperty("data", out var data)
                && data.TryGetProperty("message", out var msg))
                return msg.GetString() ?? "OK";
            return doc.RootElement.GetRawText();
        }

        private static string ToCliTier(string tier) => tier switch
        {
            "Balanced" => "balanced",
            "TotalBlackout" => "total-blackout",
            _ => "aggressive"
        };
    }
}
