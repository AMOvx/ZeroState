using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ZeroState.Core
{
    public sealed class DetectedGame
    {
        public string Name { get; set; } = "";
        public string ExePath { get; set; } = "";
        public string Store { get; set; } = "";
        public List<string> LauncherStubs { get; set; } = new();
    }

    public sealed class WindowsOptimizerState
    {
        public bool GameDvrEnabled { get; set; }
        public bool GameModeEnabled { get; set; }
        public bool HagsEnabled { get; set; }
        public bool SvcHostConsolidated { get; set; }
        public int SvcHostCount { get; set; }
        public int LiveProcessCount { get; set; }
        public List<string> HighPerfGpuExes { get; set; } = new();

        public int PendingRecommendations =>
            (GameDvrEnabled ? 1 : 0) + (!GameModeEnabled ? 1 : 0) + (!SvcHostConsolidated ? 1 : 0);
    }

    /// <summary>
    /// Live scanner reading actual installed games from Steam, Epic Games, Riot, and Local AI
    /// plus real Windows Registry state for Game DVR, Game Mode, HAGS, and DirectX GPU preferences.
    /// Zero dummy/hardcoded entries.
    /// </summary>
    public static class SystemScanner
    {
        private static readonly string[] IgnoredSteamTitles =
        {
            "steamworks common redistributables",
            "steam linux runtime",
            "proton ",
            "steamvr",
            "directx"
        };

        private static readonly string[] IgnoredExeFragments =
        {
            "unins", "vcredist", "vc_redist", "dxsetup", "crash", "prereq", "redist",
            "setup", "installer", "cleanup", "updater", "patcher", "helper",
            "easyanticheat", "battleye", "beservice", "report", "benchmark_tool",
            "dotnet", "ndp4", "physx", "openal", "oalinst", "webview", "cef",
            "activation", "diagnostics", "configtool", "editor", "sdk", "server"
        };

        private static readonly string[] LauncherStubNames =
        {
            "launcher.exe", "playrdr2.exe", "playgtav.exe", "redprelauncher.exe",
            "start_protected_game.exe", "codlauncher.exe", "fortnitelauncher.exe"
        };

        public static List<DetectedGame> DiscoverInstalledGames()
        {
            var found = new List<DetectedGame>();
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddUnique(DetectedGame g)
            {
                if (string.IsNullOrWhiteSpace(g.ExePath) || !File.Exists(g.ExePath)) return;
                if (seenPaths.Add(Path.GetFullPath(g.ExePath)))
                    found.Add(g);
            }

            foreach (var g in ScanEpicGames()) AddUnique(g);
            foreach (var g in ScanSteamGames()) AddUnique(g);
            foreach (var g in ScanRiotGames()) AddUnique(g);
            foreach (var g in ScanLocalAi()) AddUnique(g);

            return found.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static IEnumerable<DetectedGame> ScanEpicGames()
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Epic", "EpicGamesLauncher", "Data", "Manifests");
            if (!Directory.Exists(dir)) yield break;

            foreach (var file in Directory.EnumerateFiles(dir, "*.item"))
            {
                DetectedGame? item = null;
                try
                {
                    var json = File.ReadAllText(file, Encoding.UTF8);
                    using var doc = JsonDocument.Parse(json);
                    var root = doc.RootElement;

                    if (root.TryGetProperty("bIsIncompleteInstall", out var inc) && inc.ValueKind == JsonValueKind.True)
                        continue;

                    var name = root.TryGetProperty("DisplayName", out var n) ? n.GetString()?.Trim() : null;
                    var loc = root.TryGetProperty("InstallLocation", out var l) ? l.GetString()?.Trim() : null;
                    var launch = root.TryGetProperty("LaunchExecutable", out var ex) ? ex.GetString()?.Trim() : null;
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(loc) || !Directory.Exists(loc))
                        continue;

                    var stubs = new List<string>();
                    string? exePath = null;
                    if (!string.IsNullOrWhiteSpace(launch))
                    {
                        var candidate = Path.GetFullPath(Path.Combine(loc, launch.Replace('/', Path.DirectorySeparatorChar)));
                        if (File.Exists(candidate))
                        {
                            var baseName = Path.GetFileName(candidate);
                            if (LauncherStubNames.Contains(baseName, StringComparer.OrdinalIgnoreCase))
                            {
                                stubs.Add(baseName);
                                // Look for the real game executable in the same directory as the launcher stub
                                var siblingDir = Path.GetDirectoryName(candidate)!;
                                var siblingReal = PickPrimaryExecutable(siblingDir, name, maxDepth: 1);
                                exePath = siblingReal ?? candidate;
                            }
                            else
                            {
                                exePath = candidate;
                            }
                        }
                    }

                    exePath ??= PickPrimaryExecutable(loc, name, maxDepth: 3);
                    if (exePath != null)
                    {
                        item = new DetectedGame
                        {
                            Name = CleanDisplayName(name),
                            ExePath = exePath,
                            Store = "Epic",
                            LauncherStubs = stubs
                        };
                    }
                }
                catch { }

                if (item != null) yield return item;
            }
        }

        private static IEnumerable<DetectedGame> ScanSteamGames()
        {
            var steamRoot = ReadSteamPath();
            if (string.IsNullOrWhiteSpace(steamRoot) || !Directory.Exists(steamRoot)) yield break;

            var libraries = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { steamRoot };
            var vdfPath = Path.Combine(steamRoot, "steamapps", "libraryfolders.vdf");
            if (File.Exists(vdfPath))
            {
                try
                {
                    var vdf = File.ReadAllText(vdfPath, Encoding.UTF8);
                    foreach (Match m in Regex.Matches(vdf, "\"path\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase))
                    {
                        var p = m.Groups[1].Value.Replace(@"\\", @"\");
                        if (Directory.Exists(p)) libraries.Add(p);
                    }
                }
                catch { }
            }

            foreach (var lib in libraries)
            {
                var appsDir = Path.Combine(lib, "steamapps");
                var commonDir = Path.Combine(appsDir, "common");
                if (!Directory.Exists(appsDir) || !Directory.Exists(commonDir)) continue;

                foreach (var acf in Directory.EnumerateFiles(appsDir, "appmanifest_*.acf"))
                {
                    DetectedGame? game = null;
                    try
                    {
                        var raw = File.ReadAllText(acf, Encoding.UTF8);
                        var nameMatch = Regex.Match(raw, "\"name\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase);
                        var dirMatch = Regex.Match(raw, "\"installdir\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase);
                        if (!nameMatch.Success || !dirMatch.Success) continue;

                        var rawName = nameMatch.Groups[1].Value.Trim();
                        if (IgnoredSteamTitles.Any(x => rawName.Contains(x, StringComparison.OrdinalIgnoreCase)))
                            continue;

                        var gameDir = Path.Combine(commonDir, dirMatch.Groups[1].Value.Trim());
                        if (!Directory.Exists(gameDir)) continue;

                        var exe = PickPrimaryExecutable(gameDir, rawName, maxDepth: 4);
                        if (exe != null)
                        {
                            var stubs = FindLauncherStubs(gameDir, exe);
                            game = new DetectedGame
                            {
                                Name = CleanDisplayName(rawName),
                                ExePath = exe,
                                Store = "Steam",
                                LauncherStubs = stubs
                            };
                        }
                    }
                    catch { }

                    if (game != null) yield return game;
                }
            }
        }

        private static IEnumerable<DetectedGame> ScanRiotGames()
        {
            foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
            {
                var val = Path.Combine(drive.RootDirectory.FullName, "Riot Games", "VALORANT", "live",
                    "ShooterGame", "Binaries", "Win64", "VALORANT-Win64-Shipping.exe");
                if (File.Exists(val))
                    yield return new DetectedGame { Name = "VALORANT", ExePath = val, Store = "Riot", LauncherStubs = new() { "VALORANT.exe" } };

                var lol = Path.Combine(drive.RootDirectory.FullName, "Riot Games", "League of Legends", "Game", "League of Legends.exe");
                if (File.Exists(lol))
                    yield return new DetectedGame { Name = "League of Legends", ExePath = lol, Store = "Riot" };
            }
        }

        private static IEnumerable<DetectedGame> ScanLocalAi()
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var ollama = Path.Combine(localApp, "Programs", "Ollama", "ollama.exe");
            if (File.Exists(ollama))
                yield return new DetectedGame { Name = "Ollama Local LLM", ExePath = ollama, Store = "Local AI" };

            var lmStudio = Path.Combine(localApp, "LM-Studio", "LM Studio.exe");
            if (File.Exists(lmStudio))
                yield return new DetectedGame { Name = "LM Studio", ExePath = lmStudio, Store = "Local AI" };
        }

        private static string? ReadSteamPath()
        {
            try
            {
                using var k = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam");
                var p = k?.GetValue("SteamPath") as string;
                if (!string.IsNullOrWhiteSpace(p)) return p.Replace('/', Path.DirectorySeparatorChar);
            }
            catch { }
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Valve\Steam");
                var p = k?.GetValue("InstallPath") as string;
                if (!string.IsNullOrWhiteSpace(p)) return p;
            }
            catch { }
            return null;
        }

        private static string? PickPrimaryExecutable(string rootDir, string gameName, int maxDepth)
        {
            var exes = new List<FileInfo>();
            CollectExes(rootDir, 0, maxDepth, exes);
            if (exes.Count == 0) return null;

            string normGame = new string(gameName.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
            var filtered = exes.Where(f =>
            {
                var low = f.Name.ToLowerInvariant();
                if (LauncherStubNames.Contains(low)) return false;
                if (IgnoredExeFragments.Any(frag => low.Contains(frag))) return false;
                if (f.FullName.Contains(@"_CommonRedist", StringComparison.OrdinalIgnoreCase)) return false;
                if (f.FullName.Contains(@"\Redist\", StringComparison.OrdinalIgnoreCase)) return false;
                return f.Length >= 256 * 1024; // ignore tiny stub shims (<256 KB) when real binaries exist
            }).ToList();

            if (filtered.Count == 0)
                filtered = exes.Where(f => !IgnoredExeFragments.Any(frag => f.Name.ToLowerInvariant().Contains(frag))).ToList();
            if (filtered.Count == 0) return null;

            // Score candidates: Shipping/Win64 game binary + name match + binary size
            return filtered
                .OrderByDescending(f =>
                {
                    long score = 0;
                    var stem = new string(Path.GetFileNameWithoutExtension(f.Name).Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
                    if (stem.Contains("win64shipping")) score += 500_000_000;
                    if (!string.IsNullOrEmpty(normGame) && (stem.Contains(normGame) || normGame.Contains(stem)) && stem.Length >= 3)
                        score += 300_000_000;
                    if (f.FullName.Contains(@"\Win64\", StringComparison.OrdinalIgnoreCase)) score += 100_000_000;
                    score += Math.Min(f.Length, 400_000_000);
                    return score;
                })
                .First()
                .FullName;
        }

        private static void CollectExes(string dir, int depth, int maxDepth, List<FileInfo> acc)
        {
            if (depth > maxDepth) return;
            try
            {
                foreach (var f in Directory.EnumerateFiles(dir, "*.exe"))
                    acc.Add(new FileInfo(f));
                if (depth < maxDepth)
                {
                    foreach (var sub in Directory.EnumerateDirectories(dir))
                    {
                        var name = Path.GetFileName(sub);
                        if (name.StartsWith('.') || name.Equals("_CommonRedist", StringComparison.OrdinalIgnoreCase)
                            || name.Equals("DirectX", StringComparison.OrdinalIgnoreCase)
                            || name.Equals("Redist", StringComparison.OrdinalIgnoreCase)
                            || name.Equals("EasyAntiCheat", StringComparison.OrdinalIgnoreCase))
                            continue;
                        CollectExes(sub, depth + 1, maxDepth, acc);
                    }
                }
            }
            catch { }
        }

        private static List<string> FindLauncherStubs(string gameDir, string primaryExe)
        {
            var stubs = new List<string>();
            var primaryName = Path.GetFileName(primaryExe);
            try
            {
                foreach (var f in Directory.EnumerateFiles(gameDir, "*.exe"))
                {
                    var name = Path.GetFileName(f);
                    if (!name.Equals(primaryName, StringComparison.OrdinalIgnoreCase)
                        && LauncherStubNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                        stubs.Add(name);
                }
            }
            catch { }
            return stubs;
        }

        private static string CleanDisplayName(string raw) =>
            raw.Replace("®", "").Replace("™", "").Replace("Â", "").Trim();

        // ---- Live Windows & GPU Registry Optimizer ----

        public static WindowsOptimizerState ReadWindowsOptimizerState()
        {
            var st = new WindowsOptimizerState();

            // 1. Xbox Game DVR (enabled if either key is missing or == 1)
            bool dvrStore = ReadDword(Registry.CurrentUser, @"System\GameConfigStore", "GameDVR_Enabled", 1) != 0;
            bool dvrCapture = ReadDword(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 1) != 0;
            st.GameDvrEnabled = dvrStore || dvrCapture;

            // 2. Windows Game Mode (default 1 on Windows 10/11)
            st.GameModeEnabled = ReadDword(Registry.CurrentUser, @"Software\Microsoft\GameBar", "AutoGameModeEnabled", 1) != 0;

            // 3. Hardware-Accelerated GPU Scheduling (read-only status)
            st.HagsEnabled = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 1) == 2;

            // 4. Windows Service Host Grouping (SvcHostSplitThresholdInKB; default 380000 KB = ~3.5 GB)
            long totalRamKb = Math.Max(4 * 1024 * 1024L, GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1024L);
            int splitKb = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB", 380000);
            st.SvcHostConsolidated = splitKb >= totalRamKb || splitKb >= 16_000_000;
            try
            {
                var all = System.Diagnostics.Process.GetProcesses();
                st.LiveProcessCount = all.Length;
                st.SvcHostCount = all.Count(p => p.ProcessName.Equals("svchost", StringComparison.OrdinalIgnoreCase));
                foreach (var p in all) p.Dispose();
            }
            catch { }

            // 5. Existing High-Performance Discrete GPU overrides
            try
            {
                using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\DirectX\UserGpuPreferences");
                if (k != null)
                {
                    foreach (var valName in k.GetValueNames())
                    {
                        if (string.IsNullOrWhiteSpace(valName)) continue;
                        var val = k.GetValue(valName) as string ?? "";
                        if (val.Contains("GpuPreference=2", StringComparison.OrdinalIgnoreCase))
                            st.HighPerfGpuExes.Add(valName);
                    }
                }
            }
            catch { }

            st.HighPerfGpuExes.Sort(StringComparer.OrdinalIgnoreCase);
            return st;
        }

        public static void SetSvcHostConsolidationElevated(bool consolidate)
        {
            using var k = Registry.LocalMachine.CreateSubKey(@"SYSTEM\CurrentControlSet\Control");
            if (consolidate)
            {
                // Official Microsoft documented setting: set threshold above installed RAM so Windows merges
                // compatible svchost.exe instances (~43 -> ~14) on next boot. 100% safe & reversible.
                long ramKb = Math.Max(16 * 1024 * 1024L, (GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1024L) + 1024 * 1024L);
                int clamped = (int)Math.Min(ramKb, 0x04000000); // cap at 64 GB KB (fits signed 32-bit DWORD)
                k.SetValue("SvcHostSplitThresholdInKB", clamped, RegistryValueKind.DWord);
            }
            else
            {
                k.SetValue("SvcHostSplitThresholdInKB", 380000, RegistryValueKind.DWord);
            }
        }

        public static string SetGameDvr(bool enabled)
        {
            int v = enabled ? 1 : 0;
            using (var k1 = Registry.CurrentUser.CreateSubKey(@"System\GameConfigStore"))
                k1.SetValue("GameDVR_Enabled", v, RegistryValueKind.DWord);
            using (var k2 = Registry.CurrentUser.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR"))
                k2.SetValue("AppCaptureEnabled", v, RegistryValueKind.DWord);
            return enabled ? "Xbox Game DVR re-enabled." : "Xbox Game DVR disabled — background capture overhead removed.";
        }

        public static string SetGameMode(bool enabled)
        {
            using var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\GameBar");
            k.SetValue("AutoGameModeEnabled", enabled ? 1 : 0, RegistryValueKind.DWord);
            return enabled ? "Windows Game Mode enabled." : "Windows Game Mode turned off.";
        }

        public static string SetHighPerfGpuDirect(string exePath)
        {
            var full = Path.GetFullPath(exePath);
            using var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\DirectX\UserGpuPreferences");
            k.SetValue(full, "GpuPreference=2;", RegistryValueKind.String);
            return $"Locked {Path.GetFileName(full)} to High-Performance discrete GPU.";
        }

        public static string RemoveHighPerfGpuOverride(string exePath)
        {
            using var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\DirectX\UserGpuPreferences");
            k.DeleteValue(exePath, false);
            return $"Removed GPU override for {Path.GetFileName(exePath)}.";
        }

        private static int ReadDword(RegistryKey root, string subKey, string valueName, int defaultValue)
        {
            try
            {
                using var k = root.OpenSubKey(subKey);
                var obj = k?.GetValue(valueName);
                if (obj is int i) return i;
            }
            catch { }
            return defaultValue;
        }
    }
}
