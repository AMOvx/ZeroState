using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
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
        public bool MouseAccelDisabled { get; set; }
        public bool WindowedGamesOptimized { get; set; }
        public bool SteamInstalled { get; set; }
        public bool SteamWebHelperOptimized { get; set; }
        public bool EdgeBackgroundDisabled { get; set; }
        public int SvcHostCount { get; set; }
        public int LiveProcessCount { get; set; }
        public List<string> HighPerfGpuExes { get; set; } = new();

        public int PendingRecommendations =>
            (GameDvrEnabled ? 1 : 0)
            + (!GameModeEnabled ? 1 : 0)
            + (!SvcHostConsolidated ? 1 : 0)
            + (!MouseAccelDisabled ? 1 : 0)
            + (!WindowedGamesOptimized ? 1 : 0)
            + (SteamInstalled && !SteamWebHelperOptimized ? 1 : 0);
    }

    /// <summary>
    /// Live multi-store game scanner reading real installed games from Steam, Battle.net, Epic Games,
    /// Riot, Xbox / Game Pass, EA App, Ubisoft Connect, and Local AI — strictly read-only.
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
            "setup", "installer", "cleanup", "cleaner", "updater", "patcher", "helper",
            "easyanticheat", "battleye", "beservice", "report", "benchmark_tool",
            "dotnet", "ndp4", "physx", "openal", "oalinst", "webview", "cef",
            "activation", "diagnostics", "configtool", "editor", "sdk", "server",
            "brokerservice", "brokerinstaller", "attestation", "ccsdownloader", "bootstrapper"
        };

        private static readonly string[] LauncherStubNames =
        {
            "launcher.exe", "playrdr2.exe", "playgtav.exe", "redprelauncher.exe",
            "start_protected_game.exe", "codlauncher.exe", "bootstrapper.exe",
            "fortnitelauncher.exe", "gamelaunchhelper.exe"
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

            foreach (var g in ScanSteamGames()) AddUnique(g);
            foreach (var g in ScanBattleNetGames()) AddUnique(g);
            foreach (var g in ScanEpicGames()) AddUnique(g);
            foreach (var g in ScanRiotGames()) AddUnique(g);
            foreach (var g in ScanXboxGames()) AddUnique(g);
            foreach (var g in ScanEaGames()) AddUnique(g);
            foreach (var g in ScanUbisoftGames()) AddUnique(g);
            foreach (var g in ScanLocalAi()) AddUnique(g);

            return found.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static IEnumerable<DetectedGame> ScanBattleNetGames()
        {
            var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Parse C:\ProgramData\Battle.net\Agent\product.db for installed directory paths (strictly read-only bytes scan)
            var productDb = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Battle.net", "Agent", "product.db");
            if (File.Exists(productDb))
            {
                try
                {
                    var bytes = File.ReadAllBytes(productDb);
                    var ascii = Encoding.UTF8.GetString(bytes);
                    foreach (Match m in Regex.Matches(ascii, @"[A-Za-z]:[/\\][^\x00-\x1F""<>|\*\?]{3,180}"))
                    {
                        var candidate = m.Value.Replace('/', Path.DirectorySeparatorChar).TrimEnd('\\', ' ');
                        if (Directory.Exists(candidate) && !candidate.Contains(@"\Battle.net", StringComparison.OrdinalIgnoreCase))
                            dirs.Add(candidate);
                    }
                }
                catch { }
            }

            // 2. Check Blizzard / Activision Uninstall registry keys
            var uninstallRoots = new[]
            {
                (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
            };
            foreach (var (hive, sub) in uninstallRoots)
            {
                try
                {
                    using var k = hive.OpenSubKey(sub);
                    if (k == null) continue;
                    foreach (var name in k.GetSubKeyNames())
                    {
                        using var sk = k.OpenSubKey(name);
                        var pub = sk?.GetValue("Publisher") as string ?? "";
                        var disp = sk?.GetValue("DisplayName") as string ?? "";
                        var loc = sk?.GetValue("InstallLocation") as string ?? "";
                        if (string.IsNullOrWhiteSpace(loc) || !Directory.Exists(loc)) continue;
                        if ((pub.Contains("Blizzard", StringComparison.OrdinalIgnoreCase)
                             || pub.Contains("Activision", StringComparison.OrdinalIgnoreCase))
                            && !disp.Equals("Battle.net", StringComparison.OrdinalIgnoreCase))
                        {
                            dirs.Add(loc);
                        }
                    }
                }
                catch { }
            }

            foreach (var dir in dirs)
            {
                var gameName = Path.GetFileName(dir.TrimEnd('\\'));
                if (string.IsNullOrWhiteSpace(gameName)) continue;
                var exe = PickPrimaryExecutable(dir, gameName, maxDepth: 3);
                if (exe != null)
                {
                    var stubs = FindLauncherStubs(dir, exe);
                    yield return new DetectedGame
                    {
                        Name = CleanDisplayName(gameName),
                        ExePath = exe,
                        Store = "Battle.net",
                        LauncherStubs = stubs
                    };
                }
            }
        }

        private static IEnumerable<DetectedGame> ScanXboxGames()
        {
            foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
            {
                var xboxRoot = Path.Combine(drive.RootDirectory.FullName, "XboxGames");
                if (!Directory.Exists(xboxRoot)) continue;

                IEnumerable<string> subDirs;
                try { subDirs = Directory.EnumerateDirectories(xboxRoot); }
                catch { continue; }

                foreach (var gameDir in subDirs)
                {
                    DetectedGame? found = null;
                    try
                    {
                        var contentDir = Directory.Exists(Path.Combine(gameDir, "Content"))
                            ? Path.Combine(gameDir, "Content")
                            : gameDir;
                        var manifestPath = Path.Combine(contentDir, "AppxManifest.xml");
                        if (!File.Exists(manifestPath)) continue;

                        var doc = XDocument.Load(manifestPath);
                        var displayName = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "DisplayName")?.Value?.Trim();
                        if (string.IsNullOrWhiteSpace(displayName) || displayName.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                            displayName = Path.GetFileName(gameDir);

                        var appExec = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Application")?.Attribute("Executable")?.Value?.Trim();
                        string? exePath = null;
                        if (!string.IsNullOrWhiteSpace(appExec))
                        {
                            var cand = Path.GetFullPath(Path.Combine(contentDir, appExec.Replace('/', Path.DirectorySeparatorChar)));
                            if (File.Exists(cand) && !Path.GetFileName(cand).Equals("gamelaunchhelper.exe", StringComparison.OrdinalIgnoreCase))
                                exePath = cand;
                        }
                        exePath ??= PickPrimaryExecutable(contentDir, displayName, maxDepth: 3);
                        if (exePath != null)
                        {
                            var stubs = FindLauncherStubs(contentDir, exePath);
                            found = new DetectedGame
                            {
                                Name = CleanDisplayName(displayName),
                                ExePath = exePath,
                                Store = "Xbox",
                                LauncherStubs = stubs
                            };
                        }
                    }
                    catch { }
                    if (found != null) yield return found;
                }
            }
        }

        private static IEnumerable<DetectedGame> ScanEaGames()
        {
            var keys = new[] { @"SOFTWARE\EA Games", @"SOFTWARE\WOW6432Node\EA Games" };
            foreach (var keyPath in keys)
            {
                RegistryKey? root = null;
                try { root = Registry.LocalMachine.OpenSubKey(keyPath); } catch { }
                if (root == null) continue;
                using (root)
                {
                    foreach (var subName in root.GetSubKeyNames())
                    {
                        DetectedGame? g = null;
                        try
                        {
                            using var sk = root.OpenSubKey(subName);
                            var dir = sk?.GetValue("Install Dir") as string;
                            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
                            var exe = PickPrimaryExecutable(dir, subName, maxDepth: 3);
                            if (exe != null)
                            {
                                g = new DetectedGame
                                {
                                    Name = CleanDisplayName(subName),
                                    ExePath = exe,
                                    Store = "EA App",
                                    LauncherStubs = FindLauncherStubs(dir, exe)
                                };
                            }
                        }
                        catch { }
                        if (g != null) yield return g;
                    }
                }
            }
        }

        private static IEnumerable<DetectedGame> ScanUbisoftGames()
        {
            RegistryKey? root = null;
            try { root = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs"); } catch { }
            if (root == null) yield break;
            using (root)
            {
                foreach (var subName in root.GetSubKeyNames())
                {
                    DetectedGame? g = null;
                    try
                    {
                        using var sk = root.OpenSubKey(subName);
                        var dir = (sk?.GetValue("InstallDir") as string)?.Replace('/', Path.DirectorySeparatorChar).TrimEnd('\\');
                        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
                        var name = Path.GetFileName(dir);
                        var exe = PickPrimaryExecutable(dir, name, maxDepth: 3);
                        if (exe != null)
                        {
                            g = new DetectedGame
                            {
                                Name = CleanDisplayName(name),
                                ExePath = exe,
                                Store = "Ubisoft",
                                LauncherStubs = FindLauncherStubs(dir, exe)
                            };
                        }
                    }
                    catch { }
                    if (g != null) yield return g;
                }
            }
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

            // Direct match for Call of Duty HQ primary executable
            var codExe = exes.FirstOrDefault(f => f.Name.Equals("cod.exe", StringComparison.OrdinalIgnoreCase));
            if (codExe != null) return codExe.FullName;

            string normGame = new string(gameName.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
            var filtered = exes.Where(f =>
            {
                var low = f.Name.ToLowerInvariant();
                if (LauncherStubNames.Contains(low)) return false;
                if (IgnoredExeFragments.Any(frag => low.Contains(frag))) return false;
                if (f.FullName.Contains(@"_CommonRedist", StringComparison.OrdinalIgnoreCase)) return false;
                if (f.FullName.Contains(@"\Redist\", StringComparison.OrdinalIgnoreCase)) return false;
                return f.Length >= 256 * 1024;
            }).ToList();

            if (filtered.Count == 0)
                filtered = exes.Where(f => !IgnoredExeFragments.Any(frag => f.Name.ToLowerInvariant().Contains(frag))).ToList();
            if (filtered.Count == 0) return null;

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

            bool dvrStore = ReadDword(Registry.CurrentUser, @"System\GameConfigStore", "GameDVR_Enabled", 1) != 0;
            bool dvrCapture = ReadDword(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 1) != 0;
            st.GameDvrEnabled = dvrStore || dvrCapture;

            st.GameModeEnabled = ReadDword(Registry.CurrentUser, @"Software\Microsoft\GameBar", "AutoGameModeEnabled", 1) != 0;
            st.HagsEnabled = ReadDword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 1) == 2;

            // Mouse Acceleration ("Enhance Pointer Precision")
            var mp = new int[3];
            if (SystemParametersInfo(SpiGetMouse, 0, mp, 0))
            {
                st.MouseAccelDisabled = mp[2] == 0;
            }
            else
            {
                var ms = ReadString(Registry.CurrentUser, @"Control Panel\Mouse", "MouseSpeed");
                st.MouseAccelDisabled = ms == "0";
            }

            // Windowed Games Optimizations (Flip Model)
            var dxGlobal = ReadString(Registry.CurrentUser, @"Software\Microsoft\DirectX\UserGpuPreferences", "DirectXUserGlobalSettings");
            st.WindowedGamesOptimized = !dxGlobal.Contains("SwapEffectUpgradeEnable=0", StringComparison.OrdinalIgnoreCase);

            // Steam WebHelper Chromium GPU/RAM Tax
            var steamExe = ReadString(Registry.CurrentUser, @"Software\Valve\Steam", "SteamExe");
            st.SteamInstalled = !string.IsNullOrWhiteSpace(steamExe);
            if (st.SteamInstalled)
            {
                int gpuW = ReadDword(Registry.CurrentUser, @"Software\Valve\Steam", "GPUAccelWebViewsV3", 1);
                int h264 = ReadDword(Registry.CurrentUser, @"Software\Valve\Steam", "H264HWAccel", 1);
                st.SteamWebHelperOptimized = gpuW == 0 && h264 == 0;
            }

            // Microsoft Edge Background & Startup Boost
            int edgeBg = ReadDword(Registry.CurrentUser, @"Software\Policies\Microsoft\Edge", "BackgroundModeEnabled", -1);
            int edgeBoost = ReadDword(Registry.CurrentUser, @"Software\Policies\Microsoft\Edge", "StartupBoostEnabled", -1);
            st.EdgeBackgroundDisabled = edgeBg == 0 && edgeBoost == 0;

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
                long ramKb = Math.Max(16 * 1024 * 1024L, (GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1024L) + 1024 * 1024L);
                int clamped = (int)Math.Min(ramKb, 0x04000000);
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

        public static string SetMouseAccelerationDisabled(bool disable)
        {
            int[] p = disable ? new[] { 0, 0, 0 } : new[] { 6, 10, 1 };
            SystemParametersInfo(SpiSetMouse, 0, p, SpiFUpdateIniFile | SpiFSendChange);
            try
            {
                using var k = Registry.CurrentUser.CreateSubKey(@"Control Panel\Mouse");
                k.SetValue("MouseThreshold1", p[0].ToString(), RegistryValueKind.String);
                k.SetValue("MouseThreshold2", p[1].ToString(), RegistryValueKind.String);
                k.SetValue("MouseSpeed", p[2].ToString(), RegistryValueKind.String);
            }
            catch { }
            return disable
                ? "Mouse acceleration disabled (1:1 raw cursor input applied immediately)."
                : "Restored default Windows Enhance Pointer Precision.";
        }

        public static string SetWindowedGamesOptimized(bool enabled)
        {
            using var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\DirectX\UserGpuPreferences");
            var existing = k.GetValue("DirectXUserGlobalSettings") as string ?? "";
            var parts = existing
                .Split(';', StringSplitOptions.RemoveEmptyEntries)
                .Where(x => !x.StartsWith("SwapEffectUpgradeEnable=", StringComparison.OrdinalIgnoreCase))
                .ToList();
            parts.Add(enabled ? "SwapEffectUpgradeEnable=1" : "SwapEffectUpgradeEnable=0");
            k.SetValue("DirectXUserGlobalSettings", string.Join(";", parts) + ";", RegistryValueKind.String);
            return enabled
                ? "Windowed Games Optimizations (DirectX Flip Model) enabled."
                : "Windowed Games Optimizations disabled.";
        }

        public static string SetSteamWebHelperOptimized(bool optimize)
        {
            int val = optimize ? 0 : 1;
            using var k = Registry.CurrentUser.CreateSubKey(@"Software\Valve\Steam");
            k.SetValue("GPUAccelWebViewsV3", val, RegistryValueKind.DWord);
            k.SetValue("H264HWAccel", val, RegistryValueKind.DWord);
            k.SetValue("SmoothScrollWebViews", val, RegistryValueKind.DWord);
            return optimize
                ? "Steam WebHelper optimized (GPU WebView acceleration off — restart Steam to lower idle RAM & VRAM)."
                : "Restored default Steam WebHelper acceleration settings (restart Steam to apply).";
        }

        public static string SetEdgeBackgroundDisabled(bool disable)
        {
            using var k = Registry.CurrentUser.CreateSubKey(@"Software\Policies\Microsoft\Edge");
            if (disable)
            {
                k.SetValue("BackgroundModeEnabled", 0, RegistryValueKind.DWord);
                k.SetValue("StartupBoostEnabled", 0, RegistryValueKind.DWord);
                return "Microsoft Edge background mode & Startup Boost disabled (zero silent Edge preloads).";
            }
            k.DeleteValue("BackgroundModeEnabled", false);
            k.DeleteValue("StartupBoostEnabled", false);
            return "Restored default Microsoft Edge background settings.";
        }

        /// <summary>
        /// Session-1 interactive display refresh rate check (current Hz vs maximum native Hz at current resolution).
        /// Used to enrich PC Diagnostics when the Windows Service runs in non-interactive Session 0.
        /// </summary>
        public static HealthCheckItem? ProbeInteractiveDisplaysCheck()
        {
            try
            {
                var summaries = new List<string>();
                bool suboptimal = false;
                uint devIdx = 0;

                while (true)
                {
                    var dd = new DISPLAY_DEVICE { cb = Marshal.SizeOf<DISPLAY_DEVICE>() };
                    if (!EnumDisplayDevices(null, devIdx++, ref dd, 0)) break;
                    if ((dd.StateFlags & 0x1) == 0) continue; // DISPLAY_DEVICE_ATTACHED_TO_DESKTOP

                    var cur = new DEVMODE { dmSize = (short)Marshal.SizeOf<DEVMODE>() };
                    if (!EnumDisplaySettings(dd.DeviceName, -1, ref cur)) continue;

                    int w = cur.dmPelsWidth, h = cur.dmPelsHeight, hz = cur.dmDisplayFrequency;
                    int maxHz = hz;
                    int modeIdx = 0;
                    while (true)
                    {
                        var dm = new DEVMODE { dmSize = (short)Marshal.SizeOf<DEVMODE>() };
                        if (!EnumDisplaySettings(dd.DeviceName, modeIdx++, ref dm)) break;
                        if (dm.dmPelsWidth == w && dm.dmPelsHeight == h && dm.dmDisplayFrequency > maxHz)
                            maxHz = dm.dmDisplayFrequency;
                    }

                    if (hz > 0 && maxHz > hz + 2)
                    {
                        suboptimal = true;
                        summaries.Add($"{w}x{h} @ {hz} Hz (max {maxHz} Hz!)");
                    }
                    else if (hz > 0)
                    {
                        summaries.Add($"{w}x{h} @ {hz} Hz");
                    }
                }

                if (summaries.Count == 0) return null;
                return new HealthCheckItem
                {
                    Id = "display_hz",
                    Category = "Display",
                    Title = "Monitor Refresh Rate",
                    Status = suboptimal ? "Warning" : "Ok",
                    Value = string.Join(" · ", summaries),
                    Detail = suboptimal
                        ? "A connected display is running below its maximum supported refresh rate at the current resolution."
                        : "All active displays are running at their maximum native refresh rate.",
                    Recommendation = suboptimal
                        ? "Open Windows Settings → Display → Advanced display and pick your panel's highest Hz."
                        : null
                };
            }
            catch
            {
                return null;
            }
        }

        private const uint SpiGetMouse = 0x0003;
        private const uint SpiSetMouse = 0x0004;
        private const uint SpiFUpdateIniFile = 0x01;
        private const uint SpiFSendChange = 0x02;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SystemParametersInfo(uint uiAction, uint uiParam, int[] pvParam, uint fWinIni);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern bool EnumDisplayDevices(string? lpDevice, uint iDevNum, ref DISPLAY_DEVICE lpDisplayDevice, uint dwFlags);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern bool EnumDisplaySettings(string lpszDeviceName, int iModeNum, ref DEVMODE lpDevMode);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DISPLAY_DEVICE
        {
            public int cb;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DeviceName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceString;
            public uint StateFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceID;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceKey;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DEVMODE
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
            public short dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
            public int dmFields, dmPositionX, dmPositionY, dmDisplayOrientation, dmDisplayFixedOutput;
            public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
            public short dmLogPixels;
            public int dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
            public int dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
        }

        private static string ReadString(RegistryKey root, string subKey, string valueName)
        {
            try
            {
                using var k = root.OpenSubKey(subKey);
                return k?.GetValue(valueName) as string ?? "";
            }
            catch { return ""; }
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
