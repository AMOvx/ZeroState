using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Microsoft.Win32;
using ZeroState.Core;

namespace ZeroState.UI
{
    public partial class MainWindow : Window
    {
        private readonly ZeroStateClient _client = new();
        private readonly DispatcherTimer _statusTimer = new() { Interval = TimeSpan.FromMilliseconds(500) };

        private MachineIdentity _machine = new();
        private HardwareSummary? _hardware;
        private ProfileStore _profiles = new();
        private List<DetectedGame> _detectedGames = new();
        private WindowsOptimizerState _winState = new();
        private DryRunReport? _lastAudit;
        private List<ConfigPresetInfo> _presets = new();
        private SessionReport? _lastSession;
        private CleanReport? _lastClean;

        private string _selectedTier = "Aggressive";
        private string _auditFilter = "All";
        private int _liveProcessCount;
        private int _pausedServiceCount;
        private bool _cleaning;
        private bool _advanced;
        private bool _loaded;

        public MainWindow()
        {
            InitializeComponent();
            AboutText.Text = $"ZeroState v{Installer.Version}  ·  by AMO  ·  2 binaries (ZeroState.exe + ZeroStateCore.exe)  ·  0% UI overhead in-game  ·  Anti-cheat safe";
            SetAutoStart.IsChecked = Installer.IsAutoStartEnabled();
            _statusTimer.Tick += async (_, _) => await PollStatusAndAutoExitAsync();
            Loaded += async (_, _) => await InitializeDashboardAsync();
        }

        private async Task InitializeDashboardAsync()
        {
            _loaded = true;
            _statusTimer.Start();

            // 1. Instant local CPU/GPU probe & live Windows optimizer state (<5 ms)
            _machine = await Task.Run(HardwareProbe.ReadMachineIdentity);
            _winState = await Task.Run(SystemScanner.ReadWindowsOptimizerState);
            HeroCpu.Text = _machine.CpuName;
            HeroGpu.Text = _machine.GpuName;
            UpdateProcessCardHeadline();
            RenderOptimizer();

            // 2. Parallel load of Rust topology, real installed games (Steam/Epic/Riot), profiles, presets, last session
            var hwTask = _client.GetHardwareSummaryAsync();
            var profTask = _client.GetProfilesAsync();
            var optTask = _client.GetConfigPresetsAsync();
            var sessTask = _client.GetLastSessionReportAsync();
            var detectTask = Task.Run(SystemScanner.DiscoverInstalledGames);

            await Task.WhenAll(hwTask, profTask, optTask, sessTask, detectTask);
            _hardware = hwTask.Result;
            _profiles = profTask.Result;
            _presets = optTask.Result;
            _lastSession = sessTask.Result;
            _detectedGames = detectTask.Result;

            RenderHero();
            RenderGames();
            RenderOptimizer();
            RenderMachineTips();
            await PollStatusAndAutoExitAsync();

            // 3. Live 5-Stage Safety Engine read-only audit
            await RefreshAuditAsync(silent: true);
        }

        // ---- Zero-Overhead Auto-Exit Law: exit immediately to 0 MB / 0% CPU when a game arms ----
        private async Task PollStatusAndAutoExitAsync()
        {
            var (connected, status) = await _client.TryGetStatusAsync();

            if (connected && status != null && (status.State == "Arming" || status.State == "Isolated"))
            {
                _statusTimer.Stop();
                BgWaves.StopRendering();
                HeroLogo.StopRendering();
                SideLogo.StopRendering();
                Environment.Exit(0);
                return;
            }

            if (connected && status != null)
            {
                if (status.LiveProcessCount > 0) _liveProcessCount = status.LiveProcessCount;
                _pausedServiceCount = status.PausedServiceCount;
                RestoreServicesBtn.Visibility = _pausedServiceCount > 0 ? Visibility.Visible : Visibility.Collapsed;

                CoreDot.Fill = (Brush)FindResource("Accent");
                CoreText.Text = _pausedServiceCount > 0 ? $"Clean · {_liveProcessCount} procs" : "Core service ready";
                CoreText.Foreground = (Brush)FindResource("Text");
                CorePill.BorderBrush = new SolidColorBrush(Color.FromArgb(95, 46, 242, 200));
                ServiceDetailText.Text = "ZeroStateCore service is running under NT AUTHORITY\\SYSTEM (ETW watcher + Named Pipe IPC active).";
                UpdateProcessCardHeadline();
            }
            else
            {
                if (_liveProcessCount == 0 && _winState.LiveProcessCount > 0)
                    _liveProcessCount = _winState.LiveProcessCount;
                CoreDot.Fill = (Brush)FindResource("Warn");
                CoreText.Text = "CLI standby · click to start";
                CoreText.Foreground = (Brush)FindResource("Muted");
                CorePill.BorderBrush = (Brush)FindResource("Line2");
                ServiceDetailText.Text = "Service is not running yet (CLI fallback active). Click Start to enable automatic ETW game detection.";
            }
        }

        private void UpdateProcessCardHeadline()
        {
            int procs = _liveProcessCount > 0 ? _liveProcessCount : (_lastAudit?.TotalProcesses ?? _winState.LiveProcessCount);
            if (procs <= 0) return;

            StatRam.Text = $"{procs} Processes";
            StatRam.Foreground = (Brush)FindResource(procs <= 130 ? "Accent" : "Text");

            if (_lastClean != null)
            {
                int dropped = Math.Max(0, _lastClean.ProcessesBefore - _lastClean.ProcessesAfter);
                double gb = _lastClean.RamReclaimedMb / 1024.0;
                StatRamSub.Text = $"Down from {_lastClean.ProcessesBefore} (-{dropped}) · {_lastClean.ServicesStopped} services paused · +{gb:F1} GB freed";
            }
            else if (_lastAudit != null)
            {
                double gb = _lastAudit.EstimatedReclaimableRamMb / 1024.0;
                StatRamSub.Text = $"{gb:F1} GB reclaimable · {_lastAudit.FreezeCount} bloat apps ready · keeps Games, Discord & AMO tools untouched.";
            }
        }

        // ---- Renderers ----
        private void RenderHero()
        {
            HeroChips.Children.Clear();

            if (_hardware != null)
            {
                bool isLaptop = _hardware.FormFactor == "Laptop";
                HeroEyebrow.Text = isLaptop
                    ? "DETECTED · LAPTOP THERMAL PROFILE"
                    : "DETECTED · DESKTOP UNPARKED PROFILE";

                string pwr = isLaptop
                    ? (_hardware.OnAcPower
                        ? $"AC Online{(_hardware.BatteryPercent.HasValue ? $" ({_hardware.BatteryPercent}%)" : "")}"
                        : $"On Battery{(_hardware.BatteryPercent.HasValue ? $" ({_hardware.BatteryPercent}%)" : "")}")
                    : "AC Power";

                HeroGpu.Text = $"{_machine.GpuName}  ·  {pwr}";

                string qSets = _hardware.QuarantineCpuSetIds.Count > 0
                    ? "[" + string.Join(", ", _hardware.QuarantineCpuSetIds) + "]"
                    : "Auto";
                HeroSpecs.Text = $"{_hardware.PhysicalCoreCount}C / {_hardware.LogicalCoreCount}T  ·  {FormatTopology(_hardware.TopologyKind)}  ·  Quarantine {qSets}"
                    + (string.IsNullOrEmpty(_machine.RamLabel) ? "" : $"  ·  {_machine.RamLabel}");

                AddChip(isLaptop && !_hardware.OnAcPower ? "Battery guard" : "AC power",
                    isLaptop && !_hardware.OnAcPower ? "Warn" : "Accent");
                AddChip("Anti-cheat safe", "Accent");
                AddChip(FormatPowerMode(_hardware.RecommendedPowerMode), "Azure");
                AddChip("0% in-game UI", "Muted");
            }
            else
            {
                HeroEyebrow.Text = "CALIBRATED · READY";
                HeroSpecs.Text = $"{Environment.ProcessorCount} Logical Threads" + (string.IsNullOrEmpty(_machine.RamLabel) ? "" : $"  ·  {_machine.RamLabel}");
                AddChip("Anti-cheat safe", "Accent");
                AddChip("0% in-game UI", "Muted");
            }

            int liveProcs = _liveProcessCount > 0 ? _liveProcessCount : (_lastAudit?.TotalProcesses ?? _winState.LiveProcessCount);
            if (liveProcs > 0)
            {
                AddChip($"{liveProcs} processes", liveProcs <= 130 ? "Accent" : "Warn");
            }

            if (_lastAudit != null)
            {
                double gb = _lastAudit.EstimatedReclaimableRamMb / 1024.0;
                AddChip($"{gb:F1} GB reclaimable", "Azure");
            }
        }

        // Clean crisp rounded pills (CornerRadius=12, Segoe UI 12pt — never stretched ovals)
        private void AddChip(string text, string brushKey)
        {
            var fg = (Brush)FindResource(brushKey);
            var borderBrush = brushKey == "Muted" ? (Brush)FindResource("Line2") : fg;
            HeroChips.Children.Add(new Border
            {
                CornerRadius = new CornerRadius(12),
                BorderThickness = new Thickness(1),
                BorderBrush = borderBrush,
                Padding = new Thickness(12, 4, 12, 4),
                Margin = new Thickness(0, 0, 8, 8),
                Child = new TextBlock
                {
                    Text = text,
                    FontSize = 12,
                    Foreground = fg
                }
            });
        }

        private void RenderMachineTips()
        {
            MachineTips.Children.Clear();
            void AddTip(string bullet, string body)
            {
                var sp = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 7) };
                sp.Children.Add(new TextBlock
                {
                    Text = bullet,
                    Foreground = (Brush)FindResource("Accent"),
                    FontFamily = (FontFamily)FindResource("Mono"),
                    Margin = new Thickness(0, 0, 10, 0)
                });
                sp.Children.Add(new TextBlock { Text = body, Style = (Style)FindResource("MutedT") });
                MachineTips.Children.Add(sp);
            }

            if (_lastSession != null)
            {
                AddTip("★", $"Last session ({_lastSession.TargetName}): reclaimed {_lastSession.RamReclaimedMb} MB RAM, froze {_lastSession.FrozenCount} bloat apps, restored cleanly.");
            }
            if (_hardware?.FormFactor == "Laptop")
            {
                AddTip("→", "Laptop detected: ZeroState avoids aggressive CPU turbo spikes so shared TDP stays available for your discrete GPU.");
                AddTip("→", "Plugged in on AC? Use Optimizer → Optimus Discrete GPU if a game accidentally launches on integrated graphics.");
            }
            else
            {
                AddTip("→", "Desktop detected: ZeroState unparks performance cores and fences OS noise onto your last logical cores.");
            }
            if (_winState.SvcHostCount > 24 && !_winState.SvcHostConsolidated)
            {
                AddTip("→", $"Windows is running {_winState.SvcHostCount} split svchost.exe processes. Turn on SvcHost Grouping in Optimizer to drop ~30 processes permanently after reboot.");
            }
            AddTip("→", "Need instant recovery in-game? Press Ctrl + Alt + Shift + R anytime — handled by the 1.5 MB native tray shield.");
        }

        private List<DetectedGame> GetUntrackedDetectedGames()
        {
            var trackedNames = new HashSet<string>(
                _profiles.Profiles.Select(p => p.ExeName),
                StringComparer.OrdinalIgnoreCase);
            var trackedPaths = new HashSet<string>(
                _profiles.Profiles.Where(p => !string.IsNullOrWhiteSpace(p.ExePath)).Select(p => p.ExePath!),
                StringComparer.OrdinalIgnoreCase);

            return _detectedGames.Where(d =>
                !trackedPaths.Contains(d.ExePath) &&
                !trackedNames.Contains(Path.GetFileName(d.ExePath))).ToList();
        }

        private void RenderGames()
        {
            int tracked = _profiles.Profiles.Count;
            var untracked = GetUntrackedDetectedGames();

            if (tracked > 0)
            {
                StatGames.Text = tracked == 1 ? "1 Tracked" : $"{tracked} Tracked";
                StatGamesSub.Text = untracked.Count > 0
                    ? $"{tracked} tracked · {untracked.Count} more installed game{(untracked.Count == 1 ? "" : "s")} detected on this PC."
                    : $"ETW watches {tracked} game{(tracked == 1 ? "" : "s")} + {_profiles.WatchedFolders.Count} folder{(_profiles.WatchedFolders.Count == 1 ? "" : "s")} with 0% CPU polling.";
            }
            else if (untracked.Count > 0)
            {
                StatGames.Text = $"{untracked.Count} Found";
                var sample = string.Join(", ", untracked.Take(3).Select(g => g.Name));
                if (untracked.Count > 3) sample += $" +{untracked.Count - 3} more";
                StatGamesSub.Text = $"Detected on this PC: {sample}. Click to track for auto-isolation.";
            }
            else
            {
                StatGames.Text = "0 Tracked";
                StatGamesSub.Text = "Add any game .exe or watch a games folder for automatic zero-polling isolation.";
            }

            int badgeNum = tracked > 0 ? tracked : untracked.Count;
            GamesBadge.Visibility = badgeNum > 0 ? Visibility.Visible : Visibility.Collapsed;
            GamesBadgeText.Text = badgeNum.ToString();

            TrackAllBtn.Visibility = untracked.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

            // 1. Tracked profiles
            GamesList.Children.Clear();
            if (tracked == 0)
            {
                GamesList.Children.Add(new Border
                {
                    Style = (Style)FindResource("Card"),
                    Child = new TextBlock
                    {
                        Style = (Style)FindResource("MutedT"),
                        Text = untracked.Count > 0
                            ? "No games tracked yet. Click + Track on any game detected below, or browse any custom .exe above."
                            : "No game profiles tracked yet. Click + Browse .exe or + Watch folder above to start tracking your games."
                    }
                });
            }
            else
            {
                foreach (var p in _profiles.Profiles)
                    GamesList.Children.Add(BuildGameCard(p));
            }

            // 2. Real installed games detected on this PC
            DetectedGamesList.Children.Clear();
            DetectedGamesSection.Visibility = untracked.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            foreach (var d in untracked)
                DetectedGamesList.Children.Add(BuildDetectedGameCard(d));

            // 3. Watched folders
            FoldersList.Children.Clear();
            if (_profiles.WatchedFolders.Count == 0)
            {
                FoldersList.Children.Add(new Border
                {
                    Style = (Style)FindResource("Card"),
                    Child = new TextBlock
                    {
                        Style = (Style)FindResource("MutedT"),
                        Text = "No watched folders yet. Add a folder (like D:\\Games or your Steam library) to isolate every game launched inside it automatically."
                    }
                });
            }
            else
            {
                foreach (var f in _profiles.WatchedFolders)
                    FoldersList.Children.Add(BuildFolderCard(f));
            }
        }

        private Border BuildDetectedGameCard(DetectedGame d)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new StackPanel { Margin = new Thickness(0, 0, 16, 0) };
            var hdr = new StackPanel { Orientation = Orientation.Horizontal };
            hdr.Children.Add(new TextBlock { Text = d.Name, FontSize = 15.5, FontWeight = FontWeights.SemiBold });
            hdr.Children.Add(MakePillBadge(d.Store, "Azure"));
            left.Children.Add(hdr);
            left.Children.Add(new TextBlock { Style = (Style)FindResource("MonoT"), Margin = new Thickness(0, 4, 0, 0), Text = d.ExePath });

            var trackBtn = new Button
            {
                Style = (Style)FindResource("Small"),
                Content = "+ Track",
                BorderBrush = (Brush)FindResource("Accent"),
                Foreground = (Brush)FindResource("Accent"),
                VerticalAlignment = VerticalAlignment.Center
            };
            trackBtn.Click += async (_, _) =>
            {
                var msg = await _client.AddManualExeAsync(d.Name, d.ExePath, _selectedTier, d.LauncherStubs);
                _profiles = await _client.GetProfilesAsync();
                RenderGames();
                Toast(msg);
            };

            Grid.SetColumn(trackBtn, 1);
            g.Children.Add(left);
            g.Children.Add(trackBtn);

            return new Border
            {
                Style = (Style)FindResource("Card"),
                Margin = new Thickness(0, 0, 0, 10),
                Padding = new Thickness(20, 14, 20, 14),
                Child = g
            };
        }

        private Border BuildGameCard(GameProfile p)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new StackPanel { Margin = new Thickness(0, 0, 16, 0) };
            var titleRow = new StackPanel { Orientation = Orientation.Horizontal };
            titleRow.Children.Add(new TextBlock { Text = p.DisplayName, FontSize = 16, FontWeight = FontWeights.SemiBold });
            titleRow.Children.Add(MakePillBadge(p.Tier, "Accent"));
            left.Children.Add(titleRow);
            left.Children.Add(new TextBlock { Style = (Style)FindResource("MonoT"), Margin = new Thickness(0, 5, 0, 0), Text = p.ExePath ?? p.ExeName });
            if (p.LauncherStubs.Count > 0)
                left.Children.Add(new TextBlock { Style = (Style)FindResource("MutedT"), FontSize = 12, Margin = new Thickness(0, 3, 0, 0), Text = "Launcher stubs: " + p.StubSummary });

            var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (!string.IsNullOrWhiteSpace(p.ExePath))
            {
                var gpuBtn = new Button { Style = (Style)FindResource("Small"), Content = "High-Perf GPU", Margin = new Thickness(0, 0, 8, 0) };
                gpuBtn.Click += (_, _) =>
                {
                    var msg = SystemScanner.SetHighPerfGpuDirect(p.ExePath);
                    _winState = SystemScanner.ReadWindowsOptimizerState();
                    RenderOptimizer();
                    Toast(msg);
                };
                actions.Children.Add(gpuBtn);
            }
            if (_advanced)
            {
                var armBtn = new Button { Style = (Style)FindResource("Small"), Content = "Force arm", Margin = new Thickness(0, 0, 8, 0), BorderBrush = (Brush)FindResource("Accent"), Foreground = (Brush)FindResource("Accent") };
                armBtn.Click += async (_, _) => Toast(await _client.ForceArmAsync(p.ExePath ?? p.ExeName, p.Tier));
                actions.Children.Add(armBtn);
            }
            var delBtn = new Button { Style = (Style)FindResource("Small"), Content = "Remove" };
            delBtn.Click += async (_, _) =>
            {
                _profiles.Profiles.RemoveAll(x => string.Equals(x.Id, p.Id, StringComparison.OrdinalIgnoreCase) && string.Equals(x.ExeName, p.ExeName, StringComparison.OrdinalIgnoreCase));
                await _client.SyncProfilesAsync(_profiles);
                RenderGames();
                Toast($"Removed '{p.DisplayName}'.");
            };
            actions.Children.Add(delBtn);

            Grid.SetColumn(actions, 1);
            g.Children.Add(left);
            g.Children.Add(actions);

            return new Border { Style = (Style)FindResource("Card"), Margin = new Thickness(0, 0, 0, 10), Padding = new Thickness(20, 15, 20, 15), Child = g };
        }

        private Border BuildFolderCard(FolderWatchRule f)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new StackPanel();
            left.Children.Add(new TextBlock { Text = f.Directory, FontFamily = (FontFamily)FindResource("Mono"), FontSize = 13.5, Foreground = (Brush)FindResource("Text") });
            left.Children.Add(new TextBlock { Style = (Style)FindResource("MutedT"), Margin = new Thickness(0, 3, 0, 0), Text = $"Default tier: {f.DefaultTier}  ·  ignores uninstallers & redistributables automatically" });

            var del = new Button { Style = (Style)FindResource("Small"), Content = "Remove", VerticalAlignment = VerticalAlignment.Center };
            del.Click += async (_, _) =>
            {
                _profiles.WatchedFolders.RemoveAll(x => string.Equals(x.Directory, f.Directory, StringComparison.OrdinalIgnoreCase));
                await _client.SyncProfilesAsync(_profiles);
                RenderGames();
                Toast("Removed watched folder.");
            };
            Grid.SetColumn(del, 1);
            g.Children.Add(left);
            g.Children.Add(del);

            return new Border { Style = (Style)FindResource("Card"), Margin = new Thickness(0, 0, 0, 10), Padding = new Thickness(20, 14, 20, 14), Child = g };
        }

        private void RenderOptimizer()
        {
            // 1. Live Windows Optimizer toggles & Home Card #3 summary
            OptSvcHost.IsChecked = _winState.SvcHostConsolidated;
            OptSvcHostDetail.Text = _winState.SvcHostConsolidated
                ? $"Consolidated ✓  Currently {_winState.SvcHostCount} svchost.exe processes — split hosts stay merged across reboots."
                : $"Currently {_winState.SvcHostCount} split svchost.exe processes — enabling merges compatible hosts after reboot to keep Windows under 100 processes.";

            OptDvrOff.IsChecked = !_winState.GameDvrEnabled;
            OptDvrDetail.Text = _winState.GameDvrEnabled
                ? "Currently ENABLED in Windows — disabling eliminates silent GPU capture overhead."
                : "Disabled ✓  No background Xbox Game DVR capture overhead.";

            OptGameMode.IsChecked = _winState.GameModeEnabled;

            HagsBadgeText.Text = _winState.HagsEnabled ? "Enabled ✓" : "Off";
            var hagsBrush = (Brush)FindResource(_winState.HagsEnabled ? "Accent" : "Muted");
            HagsBadgeText.Foreground = hagsBrush;
            HagsBadge.BorderBrush = _winState.HagsEnabled ? hagsBrush : (Brush)FindResource("Line2");

            int pending = _winState.PendingRecommendations;
            int gpuCount = _winState.HighPerfGpuExes.Count;
            if (pending > 0)
            {
                StatOpt.Text = pending == 1 ? "1 Boost Ready" : $"{pending} Boosts Ready";
                StatOpt.Foreground = (Brush)FindResource("Warn");
            }
            else
            {
                StatOpt.Text = "All Tuned ✓";
                StatOpt.Foreground = (Brush)FindResource("Accent");
            }
            StatOptSub.Text = (_winState.SvcHostConsolidated ? "SvcHost grouped · " : $"{_winState.SvcHostCount} svchosts · ")
                + (_winState.GameDvrEnabled ? "DVR active · " : "DVR off · ")
                + $"{gpuCount} GPU override{(gpuCount == 1 ? "" : "s")}";

            // 2. Live DirectX Discrete GPU Overrides list
            GpuOverridesList.Children.Clear();
            if (gpuCount == 0)
            {
                GpuOverridesList.Children.Add(new TextBlock
                {
                    Style = (Style)FindResource("MutedT"),
                    Text = "No DirectX discrete GPU overrides configured yet. Click + Assign game .exe… to lock any game to your dedicated GPU."
                });
            }
            else
            {
                foreach (var exe in _winState.HighPerfGpuExes)
                {
                    var row = new Grid { Margin = new Thickness(0, 5, 0, 5) };
                    row.ColumnDefinitions.Add(new ColumnDefinition());
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                    var left = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
                    left.Children.Add(new TextBlock { Text = Path.GetFileName(exe), FontWeight = FontWeights.SemiBold, FontSize = 13.5 });
                    left.Children.Add(new TextBlock { Style = (Style)FindResource("MonoT"), FontSize = 11.5, Text = exe });

                    var rm = new Button { Style = (Style)FindResource("Small"), Content = "Remove", VerticalAlignment = VerticalAlignment.Center };
                    var capturedExe = exe;
                    rm.Click += (_, _) =>
                    {
                        Toast(SystemScanner.RemoveHighPerfGpuOverride(capturedExe));
                        _winState = SystemScanner.ReadWindowsOptimizerState();
                        RenderOptimizer();
                    };

                    Grid.SetColumn(rm, 1);
                    row.Children.Add(left);
                    row.Children.Add(rm);
                    GpuOverridesList.Children.Add(row);
                    GpuOverridesList.Children.Add(new Border { Height = 1, Background = (Brush)FindResource("Line"), Opacity = 0.65 });
                }
            }

            // 3. ONLY display XML Config Presets for games whose real config files ACTUALLY exist on this PC!
            var foundPresets = _presets.Where(p => p.ConfigFound).ToList();
            PresetsList.Children.Clear();
            DetectedPresetsSection.Visibility = foundPresets.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

            foreach (var p in foundPresets)
            {
                var g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var left = new StackPanel { Margin = new Thickness(0, 0, 18, 0) };
                var hdr = new StackPanel { Orientation = Orientation.Horizontal };
                hdr.Children.Add(new TextBlock { Text = p.GameName, FontSize = 17, FontWeight = FontWeights.SemiBold });
                hdr.Children.Add(MakePillBadge("Detected", "Accent"));
                if (p.BackupExists) hdr.Children.Add(MakePillBadge("Backup saved", "Azure"));

                left.Children.Add(hdr);
                left.Children.Add(new TextBlock { Style = (Style)FindResource("MutedT"), Margin = new Thickness(0, 6, 0, 0), Text = p.ExpectedGainNote });
                left.Children.Add(new TextBlock { Style = (Style)FindResource("MonoT"), Margin = new Thickness(0, 5, 0, 0), Text = p.ConfigPath });

                var btns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                var qBtn = new Button { Style = (Style)FindResource("Primary"), Content = "Optimized Quality", Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(16, 9, 16, 9) };
                qBtn.Click += async (_, _) =>
                {
                    Toast(await _client.ApplyConfigPresetAsync(p.GameId, "OptimizedQuality"));
                    _presets = await _client.GetConfigPresetsAsync();
                    RenderOptimizer();
                };
                var maxBtn = new Button { Style = (Style)FindResource("Ghost"), Content = "Low-End Max FPS", Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(14, 9, 14, 9) };
                maxBtn.Click += async (_, _) =>
                {
                    Toast(await _client.ApplyConfigPresetAsync(p.GameId, "LowEndMaxFps"));
                    _presets = await _client.GetConfigPresetsAsync();
                    RenderOptimizer();
                };
                var revBtn = new Button { Style = (Style)FindResource("Small"), Content = "Revert", IsEnabled = p.BackupExists };
                revBtn.Click += async (_, _) =>
                {
                    Toast(await _client.RevertConfigPresetAsync(p.GameId));
                    _presets = await _client.GetConfigPresetsAsync();
                    RenderOptimizer();
                };

                btns.Children.Add(qBtn);
                btns.Children.Add(maxBtn);
                btns.Children.Add(revBtn);

                Grid.SetColumn(btns, 1);
                g.Children.Add(left);
                g.Children.Add(btns);

                PresetsList.Children.Add(new Border { Style = (Style)FindResource("Card"), Margin = new Thickness(0, 0, 0, 12), Child = g });
            }
        }

        private Border MakePillBadge(string text, string brushKey)
        {
            var fg = (Brush)FindResource(brushKey);
            return new Border
            {
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                BorderBrush = brushKey == "Muted" ? (Brush)FindResource("Line2") : fg,
                Padding = new Thickness(9, 2, 9, 2),
                Margin = new Thickness(10, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock { Text = text, FontSize = 11, FontWeight = FontWeights.SemiBold, Foreground = fg }
            };
        }

        private async Task RefreshAuditAsync(bool silent = false)
        {
            if (!silent) Toast("Running 5-stage read-only Safety Engine audit…");
            var report = await _client.RunDryScanAsync(null, _selectedTier);
            if (report == null)
            {
                StatRam.Text = "Core offline";
                if (!silent) Toast("Could not run dry-run scan. Ensure ZeroStateCore.exe is installed.");
                return;
            }

            _lastAudit = report;
            if (_liveProcessCount == 0 && report.TotalProcesses > 0)
                _liveProcessCount = report.TotalProcesses;

            double gb = report.EstimatedReclaimableRamMb / 1024.0;
            UpdateProcessCardHeadline();

            SafetyBadge.Visibility = Visibility.Visible;
            SafetyBadgeText.Text = $"{gb:F1}G";
            SafetyTitle.Text = $"{gb:F1} GB reclaimable across {report.FreezeCount} safe processes";
            SafetySub.Text = $"Scanned {report.TotalProcesses} live processes in {report.ScanDurationMs} ms · {report.ProtectedCount} OS/Anti-Cheat/AMO protected · {report.ThrottleCount} audio/launcher kept alive.";

            RenderHero();
            RenderAuditRows();
            if (!silent) Toast($"Audit finished in {report.ScanDurationMs} ms — {gb:F1} GB reclaimable.");
        }

        private void RenderAuditRows()
        {
            AuditRows.Children.Clear();
            if (_lastAudit == null) return;

            var q = (AuditSearch.Text ?? "").Trim();
            var filtered = _lastAudit.Entries
                .Where(e => _auditFilter == "All" || string.Equals(e.Bucket, _auditFilter, StringComparison.OrdinalIgnoreCase))
                .Where(e => string.IsNullOrEmpty(q)
                    || e.ExeName.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || e.Reason.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || (e.Signer != null && e.Signer.Contains(q, StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(e => e.Bucket == "Freeze")
                .ThenByDescending(e => e.WorkingSetMb)
                .Take(120)
                .ToList();

            if (filtered.Count == 0)
            {
                AuditRows.Children.Add(new TextBlock { Style = (Style)FindResource("MutedT"), Margin = new Thickness(12), Text = "No processes match the active filter." });
                return;
            }

            foreach (var e in filtered)
            {
                var row = new Grid { Margin = new Thickness(6, 5, 6, 5) };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(72) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(210) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(82) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(122) });
                row.ColumnDefinitions.Add(new ColumnDefinition());

                var pid = new TextBlock { Text = e.Pid.ToString(), Style = (Style)FindResource("MonoT"), VerticalAlignment = VerticalAlignment.Center };
                var exe = new TextBlock { Text = e.ExeName, FontWeight = FontWeights.SemiBold, FontSize = 13, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
                var ram = new TextBlock { Text = $"{e.WorkingSetMb} MB", Style = (Style)FindResource("MonoT"), Foreground = (Brush)FindResource("Text"), VerticalAlignment = VerticalAlignment.Center };

                string bKey = e.Bucket switch { "Freeze" => "Accent", "ThrottleOnly" => "Azure", _ => "Muted" };
                string bLbl = e.Bucket switch { "Freeze" => "Freeze", "ThrottleOnly" => "Throttle", _ => "Protected" };
                var pill = MakePillBadge(bLbl, bKey);
                pill.Margin = new Thickness(0);
                pill.HorizontalAlignment = HorizontalAlignment.Left;

                var reasonText = e.Reason + (e.VramHeavyFlag ? "  [VRAM]" : "");
                var reason = new TextBlock { Text = reasonText, Style = (Style)FindResource("MutedT"), FontSize = 12, VerticalAlignment = VerticalAlignment.Center };

                Grid.SetColumn(exe, 1);
                Grid.SetColumn(ram, 2);
                Grid.SetColumn(pill, 3);
                Grid.SetColumn(reason, 4);
                row.Children.Add(pid);
                row.Children.Add(exe);
                row.Children.Add(ram);
                row.Children.Add(pill);
                row.Children.Add(reason);

                AuditRows.Children.Add(row);
                AuditRows.Children.Add(new Border { Height = 1, Background = (Brush)FindResource("Line"), Opacity = 0.65 });
            }
        }

        // ---- Navigation & Window Chrome ----
        private void Nav_Checked(object sender, RoutedEventArgs e)
        {
            if (!_loaded || sender is not RadioButton rb) return;
            string tag = rb.Tag as string ?? "Home";
            PageHome.Visibility = tag == "Home" ? Visibility.Visible : Visibility.Collapsed;
            PageGames.Visibility = tag == "Games" ? Visibility.Visible : Visibility.Collapsed;
            PageOptimizer.Visibility = tag == "Optimizer" ? Visibility.Visible : Visibility.Collapsed;
            PageSafety.Visibility = tag == "Safety" ? Visibility.Visible : Visibility.Collapsed;
            PageSettings.Visibility = tag == "Settings" ? Visibility.Visible : Visibility.Collapsed;
            Scroller.ScrollToTop();
        }

        private void Min_Click(object s, RoutedEventArgs e) => WindowState = WindowState.Minimized;
        private void Max_Click(object s, RoutedEventArgs e) => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        private void Close_Click(object s, RoutedEventArgs e) => Close();

        // ---- Quick Actions & Handlers ----
        private async void QuickAudit_Click(object s, RoutedEventArgs e)
        {
            NavSafety.IsChecked = true;
            await RefreshAuditAsync();
        }

        private void QuickAddGame_Click(object s, RoutedEventArgs e) => NavGames.IsChecked = true;
        private void QuickOptimizer_Click(object s, RoutedEventArgs e) => NavOptimizer.IsChecked = true;

        private async void Tier_Checked(object sender, RoutedEventArgs e)
        {
            if (!_loaded || sender is not RadioButton rb) return;
            _selectedTier = rb.Tag as string ?? "Aggressive";
            Toast($"Default isolation tier set to {_selectedTier}.");
            await RefreshAuditAsync(silent: true);
        }

        private async void TrackAllDetected_Click(object s, RoutedEventArgs e)
        {
            var untracked = GetUntrackedDetectedGames();
            if (untracked.Count == 0) return;

            foreach (var d in untracked)
                await _client.AddManualExeAsync(d.Name, d.ExePath, _selectedTier, d.LauncherStubs);

            _profiles = await _client.GetProfilesAsync();
            RenderGames();
            Toast($"Now tracking {untracked.Count} installed game{(untracked.Count == 1 ? "" : "s")} automatically.");
        }

        private async void RescanGames_Click(object s, RoutedEventArgs e)
        {
            _detectedGames = await Task.Run(SystemScanner.DiscoverInstalledGames);
            RenderGames();
            Toast($"Found {_detectedGames.Count} installed game{(_detectedGames.Count == 1 ? "" : "s")} across Steam, Epic & Riot.");
        }

        private void BrowseExe_Click(object s, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "Select a game or workload executable (.exe)",
                Filter = "Executables (*.exe)|*.exe"
            };
            if (dlg.ShowDialog(this) != true) return;

            var file = dlg.FileName;
            AddPathBox.Text = file;
            AddNameBox.Text = Path.GetFileNameWithoutExtension(file);
            AddStubsBox.Text = "";
            AddStubsRow.Visibility = _advanced ? Visibility.Visible : Visibility.Collapsed;
            ManualAddCard.Visibility = Visibility.Visible;
        }

        private void CancelManualAdd_Click(object s, RoutedEventArgs e) => ManualAddCard.Visibility = Visibility.Collapsed;

        private async void SaveManualGame_Click(object s, RoutedEventArgs e)
        {
            var name = AddNameBox.Text.Trim();
            var path = AddPathBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(path))
            {
                Toast("Enter both a display name and executable path.");
                return;
            }
            var stubs = (AddStubsBox.Text ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();

            var msg = await _client.AddManualExeAsync(name, path, _selectedTier, stubs);
            ManualAddCard.Visibility = Visibility.Collapsed;
            _profiles = await _client.GetProfilesAsync();
            RenderGames();
            Toast(msg);
        }

        private async void AddFolder_Click(object s, RoutedEventArgs e)
        {
            var dlg = new OpenFolderDialog { Title = "Select a games folder to watch automatically" };
            if (dlg.ShowDialog(this) != true) return;
            var msg = await _client.AddWatchedFolderAsync(dlg.FolderName, _selectedTier);
            _profiles = await _client.GetProfilesAsync();
            RenderGames();
            Toast(msg);
        }

        // ---- Live Optimizer & Deep Clean Handlers ----
        private async void CleanNow_Click(object s, RoutedEventArgs e)
        {
            if (_cleaning) return;
            _cleaning = true;
            CleanNowBtn.IsEnabled = false;
            CleanNowBtn.Content = "Cleaning…";
            Toast("Stopping non-essential services, clearing bloat & purging RAM…");

            try
            {
                var report = await _client.DeepCleanNowAsync(stopServices: true, terminateBloat: true, purgeRam: true);
                if (report == null)
                {
                    Toast("Clean failed — ensure ZeroStateCore Windows Service is running (Settings → Start service).");
                    return;
                }

                _lastClean = report;
                _liveProcessCount = report.ProcessesAfter;
                _winState = await Task.Run(SystemScanner.ReadWindowsOptimizerState);

                await PollStatusAndAutoExitAsync();
                UpdateProcessCardHeadline();
                RenderHero();
                RenderOptimizer();
                RenderMachineTips();
                await RefreshAuditAsync(silent: true);

                int dropped = Math.Max(0, report.ProcessesBefore - report.ProcessesAfter);
                double freedGb = report.RamReclaimedMb / 1024.0;
                Toast($"Cleaned in {report.DurationMs} ms: {report.ProcessesBefore} → {report.ProcessesAfter} processes (-{dropped}), {report.ServicesStopped} services paused, {report.BloatTerminated} bloat closed, +{freedGb:F1} GB freed.");
            }
            finally
            {
                CleanNowBtn.IsEnabled = true;
                CleanNowBtn.Content = "Clean now";
                _cleaning = false;
            }
        }

        private async void OptSvcHost_Click(object s, RoutedEventArgs e)
        {
            bool enable = OptSvcHost.IsChecked == true;
            Toast(enable
                ? "Consolidating Windows Service Hosts (admin approval required)…"
                : "Restoring default Windows SvcHost split threshold…");

            int rc = await Elevation.RunAdminActionAsync(enable ? "svchost-consolidate" : "svchost-default");
            _winState = await Task.Run(SystemScanner.ReadWindowsOptimizerState);
            RenderOptimizer();
            RenderMachineTips();

            if (rc == 0)
            {
                Toast(enable
                    ? "SvcHost grouping enabled — reboot once to merge ~40+ svchost.exe processes into ~14."
                    : "Restored default Windows SvcHost split threshold (applies on next reboot).");
            }
            else
            {
                Toast("Canceled — administrator approval is required to update SvcHostSplitThresholdInKB.");
            }
        }

        private void OptDvrOff_Click(object s, RoutedEventArgs e)
        {
            bool disableDvr = OptDvrOff.IsChecked == true;
            var msg = SystemScanner.SetGameDvr(!disableDvr);
            _winState = SystemScanner.ReadWindowsOptimizerState();
            RenderOptimizer();
            Toast(msg);
        }

        private void OptGameMode_Click(object s, RoutedEventArgs e)
        {
            bool enable = OptGameMode.IsChecked == true;
            var msg = SystemScanner.SetGameMode(enable);
            _winState = SystemScanner.ReadWindowsOptimizerState();
            RenderOptimizer();
            Toast(msg);
        }

        private void OpenGraphicsSettings_Click(object s, RoutedEventArgs e)
        {
            try { Process.Start(new ProcessStartInfo("ms-settings:display-advancedgraphics") { UseShellExecute = true }); }
            catch { }
        }

        private void OptimusGpu_Click(object s, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog { Title = "Assign High-Performance Discrete GPU to game .exe", Filter = "Executables (*.exe)|*.exe" };
            if (dlg.ShowDialog(this) != true) return;
            var msg = SystemScanner.SetHighPerfGpuDirect(dlg.FileName);
            _winState = SystemScanner.ReadWindowsOptimizerState();
            RenderOptimizer();
            Toast(msg);
        }

        private async void DefenderExclude_Click(object s, RoutedEventArgs e)
        {
            var dlg = new OpenFolderDialog { Title = "Select game folder for scoped Defender exclusion" };
            if (dlg.ShowDialog(this) != true) return;
            Toast(await _client.AddDefenderExclusionAsync(dlg.FolderName));
        }

        private async void RunAudit_Click(object s, RoutedEventArgs e) => await RefreshAuditAsync();

        private void AuditFilter_Checked(object sender, RoutedEventArgs e)
        {
            if (!_loaded || sender is not RadioButton rb) return;
            _auditFilter = rb.Tag as string ?? "All";
            RenderAuditRows();
        }

        private void AuditSearch_Changed(object s, TextChangedEventArgs e)
        {
            if (!_loaded) return;
            AuditSearchHint.Visibility = string.IsNullOrEmpty(AuditSearch.Text) ? Visibility.Visible : Visibility.Collapsed;
            RenderAuditRows();
        }

        private async void EmergencyRestore_Click(object s, RoutedEventArgs e)
        {
            var msg = await _client.EmergencyRestoreAsync();
            _lastClean = null;
            _winState = await Task.Run(SystemScanner.ReadWindowsOptimizerState);
            _liveProcessCount = _winState.LiveProcessCount;
            await PollStatusAndAutoExitAsync();
            UpdateProcessCardHeadline();
            RenderHero();
            RenderOptimizer();
            RenderMachineTips();
            await RefreshAuditAsync(silent: true);
            Toast(msg);
        }

        private void Guide_Click(object s, RoutedEventArgs e)
        {
            var html = Paths.FindGuideHtml();
            if (html != null)
                Process.Start(new ProcessStartInfo(html) { UseShellExecute = true });
            else
                Toast("Offline guide not found — reinstall via ZeroStateSetup.exe to extract it.");
        }

        private void OpenData_Click(object s, RoutedEventArgs e)
        {
            Directory.CreateDirectory(Paths.ProgramDataDir);
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{Paths.ProgramDataDir}\"") { UseShellExecute = false });
        }

        private void SetAutoStart_Click(object s, RoutedEventArgs e)
        {
            bool on = SetAutoStart.IsChecked == true;
            Installer.SetAutoStart(on);
            if (on)
            {
                var core = Paths.FindCoreExe();
                if (core != null) Installer.StartTrayShield(Path.GetDirectoryName(core)!);
            }
            Toast(on ? "Native tray shield enabled at Windows sign-in (0.0% idle CPU)." : "Auto-start disabled.");
        }

        private async void CorePill_Click(object s, MouseButtonEventArgs e) => await RestartServiceInteractiveAsync();
        private async void RestartService_Click(object s, RoutedEventArgs e) => await RestartServiceInteractiveAsync();

        private async Task RestartServiceInteractiveAsync()
        {
            Toast("Starting ZeroStateCore Windows Service…");
            int code = await Elevation.RunAdminActionAsync("restart-service");
            await Task.Delay(500);
            await PollStatusAndAutoExitAsync();
            Toast(code == 0 ? "ZeroStateCore Windows Service is running." : "Service action canceled or not yet installed.");
        }

        private void Advanced_Click(object s, RoutedEventArgs e)
        {
            _advanced = AdvancedSwitch.IsChecked == true;
            SetAdvanced.IsChecked = _advanced;
            RenderGames();
        }

        private void SetAdvanced_Click(object s, RoutedEventArgs e)
        {
            _advanced = SetAdvanced.IsChecked == true;
            AdvancedSwitch.IsChecked = _advanced;
            RenderGames();
        }

        private void Uninstall_Click(object s, RoutedEventArgs e)
        {
            try
            {
                Process.Start(new ProcessStartInfo(Paths.Exe, "--uninstall") { UseShellExecute = true, Verb = "runas" });
                Close();
            }
            catch { }
        }

        // ---- Toast ----
        private void Toast(string message)
        {
            ToastText.Text = message;
            ToastBox.BeginAnimation(OpacityProperty, null);
            var sb = new Storyboard();
            sb.Children.Add(new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180)));
            var outAnim = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(360)) { BeginTime = TimeSpan.FromSeconds(3.2) };
            sb.Children.Add(outAnim);
            foreach (var child in sb.Children)
            {
                Storyboard.SetTarget(child, ToastBox);
                Storyboard.SetTargetProperty(child, new PropertyPath(OpacityProperty));
            }
            sb.Begin();
        }

        private static string FormatTopology(string kind) => kind switch
        {
            "IntelHybridPE" => "Intel Hybrid P/E",
            "AmdMultiCcd" => "AMD Multi-CCD",
            "HomogeneousSmt" => "Homogeneous SMT",
            _ => kind
        };

        private static string FormatPowerMode(string mode) => mode switch
        {
            "LaptopGpuPriorityThermalBoost" => "Laptop GPU thermal",
            "LaptopEsportsUnparked" => "Laptop esports",
            "DesktopUnparked" => "Desktop unparked",
            _ => mode
        };

        internal void SelectTab(string tag)
        {
            switch (tag)
            {
                case "Home": NavHome.IsChecked = true; break;
                case "Games": NavGames.IsChecked = true; break;
                case "Optimizer": NavOptimizer.IsChecked = true; break;
                case "Safety": NavSafety.IsChecked = true; break;
                case "Settings": NavSettings.IsChecked = true; break;
            }
        }
    }
}
