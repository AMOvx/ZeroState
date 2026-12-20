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
        private readonly DispatcherTimer _telemetryTimer = new() { Interval = TimeSpan.FromMilliseconds(1500) };

        private MachineIdentity _machine = new();
        private HardwareSummary? _hardware;
        private LiveHardwareTelemetry? _telemetry;
        private ProfileStore _profiles = new();
        private List<DetectedGame> _detectedGames = new();
        private WindowsOptimizerState _winState = new();
        private DryRunReport? _lastAudit;
        private PcDiagnosticsReport? _lastDiagnostics;
        private WindowsErrorsReport? _lastWinErrors;
        private LatencyProbeReport? _lastLatency;
        private List<ConfigPresetInfo> _presets = new();
        private SessionReport? _lastSession;
        private CleanReport? _lastClean;

        private string _selectedTier = "Aggressive";
        private string _auditFilter = "All";
        private int _liveProcessCount;
        private int _pausedServiceCount;
        private bool _cleaning;
        private bool _diagLoading;
        private bool _latencyRunning;
        private bool _cacheCleaning;
        private bool _telemetryBusy;
        private bool _exitingCompletely;
        private bool _advanced;
        private bool _loaded;

        public MainWindow()
        {
            InitializeComponent();
            AboutText.Text = $"ZeroState v{Installer.Version}  ·  by AMO  ·  7-Phase Deep Game Genome Analyzer  ·  Zero-Handle Anti-Cheat Hard-Safe  ·  0% UI overhead in-game";
            SetAutoStart.IsChecked = Installer.IsAutoStartEnabled();
            SetZeroResourceClose.IsChecked = Installer.IsZeroResourceCloseEnabled();
            _statusTimer.Tick += async (_, _) => await PollStatusAndAutoExitAsync();
            _telemetryTimer.Tick += async (_, _) => await PollLiveTelemetryAsync();
            Loaded += async (_, _) => await InitializeDashboardAsync();
            Closing += Window_Closing;
        }

        private async Task InitializeDashboardAsync()
        {
            _loaded = true;
            _statusTimer.Start();
            _telemetryTimer.Start();

            // Ensure the native Win32 Tray Shield is running at normal Medium IL (if auto-start is enabled);
            // its single-instance mutex prevents duplicates cleanly.
            if (Installer.IsAutoStartEnabled())
            {
                var coreExe = Paths.FindCoreExe();
                if (coreExe != null) Installer.StartTrayShield(Path.GetDirectoryName(coreExe)!);
            }

            // 1. Instant local CPU/GPU probe & live Windows optimizer state (<5 ms)
            _machine = await Task.Run(HardwareProbe.ReadMachineIdentity);
            _winState = await Task.Run(SystemScanner.ReadWindowsOptimizerState);
            HeroCpu.Text = _machine.CpuName;
            HeroGpu.Text = _machine.GpuName;
            TelGpuModelBadge.Text = _machine.GpuName;
            UpdateProcessCardHeadline();
            RenderOptimizer();

            // 2. Parallel load of Rust topology, live telemetry, real installed games, profiles, presets, last session
            var hwTask = _client.GetHardwareSummaryAsync();
            var telTask = _client.GetLiveTelemetryAsync();
            var profTask = _client.GetProfilesAsync();
            var optTask = _client.GetConfigPresetsAsync();
            var sessTask = _client.GetLastSessionReportAsync();
            var detectTask = Task.Run(SystemScanner.DiscoverInstalledGames);

            await Task.WhenAll(hwTask, telTask, profTask, optTask, sessTask, detectTask);
            _hardware = hwTask.Result;
            _telemetry = telTask.Result;
            _profiles = profTask.Result;
            _presets = optTask.Result;
            _lastSession = sessTask.Result;
            _detectedGames = detectTask.Result;

            if (_telemetry != null) RenderLiveTelemetry(_telemetry);
            RenderHero();
            RenderGames();
            RenderOptimizer();
            RenderMachineTips();
            await PollStatusAndAutoExitAsync();

            // 3. Live 5-Stage Safety Engine read-only audit
            await RefreshAuditAsync(silent: true);
        }

        // ---- On-Demand Live Hardware Telemetry (ONLY runs while Home tab is visible; 0% when minimized/closed) ----
        private async Task PollLiveTelemetryAsync()
        {
            if (_telemetryBusy || _exitingCompletely || !IsVisible || WindowState == WindowState.Minimized || PageHome.Visibility != Visibility.Visible)
                return;

            _telemetryBusy = true;
            try
            {
                var snap = await _client.GetLiveTelemetryAsync();
                if (snap != null && !_exitingCompletely)
                {
                    _telemetry = snap;
                    if (snap.LiveProcessCount > 0) _liveProcessCount = snap.LiveProcessCount;
                    RenderLiveTelemetry(snap);
                    UpdateProcessCardHeadline();
                }
            }
            finally
            {
                _telemetryBusy = false;
            }
        }

        private void RenderLiveTelemetry(LiveHardwareTelemetry t)
        {
            const double maxBarWidth = 210.0;

            if (!string.IsNullOrWhiteSpace(t.GpuName))
                TelGpuModelBadge.Text = t.GpuName;
            if (!string.IsNullOrWhiteSpace(t.SensorSource))
                TelSourceMeta.Text = $"{t.SensorSource}  ·  pauses on minimize · 0% when closed";

            // 1. CPU Live
            TelCpuMain.Text = $"{t.CpuUsagePercent:F1}%";
            TelCpuMain.Foreground = (Brush)FindResource(t.CpuUsagePercent >= 85 ? "Warn" : "Text");
            TelCpuFill.Width = Math.Clamp(t.CpuUsagePercent / 100.0, 0.0, 1.0) * maxBarWidth;
            TelCpuFill.Background = (Brush)FindResource(t.CpuUsagePercent >= 85 ? "Warn" : "Accent");
            TelCpuSub.Text = t.CpuTempC.HasValue
                ? $"{t.LiveProcessCount} procs  ·  {t.CpuTempC.Value:F0}°C"
                : $"{t.LiveProcessCount} live processes";

            // 2. RAM Live
            double ramUsedGb = t.RamUsedMb / 1024.0;
            double ramTotalGb = t.RamTotalMb / 1024.0;
            double ramFreeGb = t.RamAvailableMb / 1024.0;
            TelRamMain.Text = $"{ramUsedGb:F1} / {ramTotalGb:F1} GB";
            TelRamMain.Foreground = (Brush)FindResource(t.RamLoadPercent >= 85 ? "Warn" : "Text");
            TelRamFill.Width = Math.Clamp(t.RamLoadPercent / 100.0, 0.0, 1.0) * maxBarWidth;
            TelRamFill.Background = (Brush)FindResource(t.RamLoadPercent >= 85 ? "Warn" : "Azure");
            TelRamSub.Text = $"{t.RamLoadPercent}% used  ·  {ramFreeGb:F1} GB free";

            // 3. GPU Usage & Electricity (Watts / Limit / Temp / Clock)
            if (t.GpuUsagePercent.HasValue && t.GpuPowerWatts.HasValue)
            {
                TelGpuMain.Text = $"{t.GpuUsagePercent.Value}%  ·  {t.GpuPowerWatts.Value:F1} W";
            }
            else if (t.GpuPowerWatts.HasValue)
            {
                TelGpuMain.Text = $"{t.GpuPowerWatts.Value:F1} W";
            }
            else if (t.GpuUsagePercent.HasValue)
            {
                TelGpuMain.Text = $"{t.GpuUsagePercent.Value}%";
            }
            else
            {
                TelGpuMain.Text = "Idle / DXGI";
            }

            double gpuRatio = t.GpuUsagePercent.HasValue
                ? t.GpuUsagePercent.Value / 100.0
                : (t.GpuPowerWatts.HasValue && t.GpuPowerLimitWatts.HasValue && t.GpuPowerLimitWatts.Value > 0
                    ? t.GpuPowerWatts.Value / t.GpuPowerLimitWatts.Value
                    : 0.0);
            bool gpuHot = t.GpuTempC.HasValue && t.GpuTempC.Value >= 82f;
            TelGpuMain.Foreground = (Brush)FindResource(gpuHot ? "Warn" : "Accent");
            TelGpuFill.Width = Math.Clamp(gpuRatio, 0.0, 1.0) * maxBarWidth;
            TelGpuFill.Background = (Brush)FindResource(gpuHot ? "Warn" : "Accent");

            var gpuParts = new List<string>();
            if (t.GpuTempC.HasValue) gpuParts.Add($"{t.GpuTempC.Value:F0}°C");
            if (t.GpuPowerWatts.HasValue && t.GpuPowerLimitWatts.HasValue)
                gpuParts.Add($"{t.GpuPowerWatts.Value:F0}/{t.GpuPowerLimitWatts.Value:F0} W");
            else if (t.GpuPowerWatts.HasValue)
                gpuParts.Add($"{t.GpuPowerWatts.Value:F1} W draw");
            if (t.GpuClockMhz.HasValue) gpuParts.Add($"{t.GpuClockMhz.Value} MHz");
            TelGpuSub.Text = gpuParts.Count > 0 ? string.Join(" · ", gpuParts) : (t.GpuName ?? "GPU sensor ready");

            // 4. GPU VRAM Live
            if (t.VramUsedMb.HasValue && t.VramTotalMb.HasValue && t.VramTotalMb.Value > 0)
            {
                double vUsedGb = t.VramUsedMb.Value / 1024.0;
                double vTotGb = t.VramTotalMb.Value / 1024.0;
                double vPct = (double)t.VramUsedMb.Value / t.VramTotalMb.Value * 100.0;
                TelVramMain.Text = $"{vUsedGb:F2} / {vTotGb:F1} GB";
                TelVramMain.Foreground = (Brush)FindResource(vPct >= 88.0 ? "Warn" : "Azure");
                TelVramFill.Width = Math.Clamp(vPct / 100.0, 0.0, 1.0) * maxBarWidth;
                TelVramFill.Background = (Brush)FindResource(vPct >= 88.0 ? "Warn" : "Azure");
                TelVramSub.Text = t.GpuMemClockMhz.HasValue
                    ? $"{vPct:F0}% used  ·  {t.GpuMemClockMhz.Value} MHz mem"
                    : $"{vPct:F0}% dedicated VRAM";
            }
            else
            {
                TelVramMain.Text = "—";
                TelVramFill.Width = 0;
                TelVramSub.Text = "Dedicated VRAM unavailable";
            }
        }

        // ---- Zero-Overhead Auto-Exit Law: exit immediately to 0 MB / 0% CPU when a game arms ----
        private async Task PollStatusAndAutoExitAsync()
        {
            if (_exitingCompletely) return;
            var (connected, status) = await _client.TryGetStatusAsync();

            if (connected && status != null && (status.State == "Arming" || status.State == "Isolated"))
            {
                _statusTimer.Stop();
                _telemetryTimer.Stop();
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
            HealthCheckPills.Children.Clear();
            void AddHealthPill(string text, string brushKey)
            {
                var fg = (Brush)FindResource(brushKey);
                HealthCheckPills.Children.Add(new Border
                {
                    CornerRadius = new CornerRadius(9),
                    BorderThickness = new Thickness(1),
                    BorderBrush = brushKey == "Muted" ? (Brush)FindResource("Line2") : fg,
                    Padding = new Thickness(10, 3, 10, 3),
                    Margin = new Thickness(0, 0, 8, 8),
                    Child = new TextBlock { Text = text, FontSize = 11.5, FontWeight = FontWeights.SemiBold, Foreground = fg }
                });
            }

            // Read-only PC Gaming Health Check (inspired by ZeroHook diagnostics — 100% safe, zero HVCI/ACL mutations)
            bool acOk = _telemetry?.OnAcPower ?? _hardware?.OnAcPower ?? true;
            AddHealthPill(acOk ? "AC Power ✓" : "On Battery ⚠", acOk ? "Accent" : "Warn");
            AddHealthPill(_winState.GameModeEnabled ? "Game Mode ✓" : "Game Mode Off", _winState.GameModeEnabled ? "Accent" : "Warn");
            AddHealthPill(!_winState.GameDvrEnabled ? "Game DVR Off ✓" : "Game DVR Active ⚠", !_winState.GameDvrEnabled ? "Accent" : "Warn");
            AddHealthPill(_winState.HagsEnabled ? "HAGS ✓" : "HAGS Off", _winState.HagsEnabled ? "Accent" : "Muted");
            AddHealthPill(_winState.SvcHostConsolidated ? "SvcHost Grouped ✓" : $"{_winState.SvcHostCount} Split SvcHosts ⚠", _winState.SvcHostConsolidated ? "Accent" : "Warn");
            AddHealthPill("HVCI / Secure Boot Untouched ✓", "Azure");
            int shieldCount = _lastAudit?.StaticShields.Count ?? 0;
            AddHealthPill(shieldCount > 0 ? $"{shieldCount} Game Shields Active ✓" : "Zero-Handle Shield ✓", "Accent");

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
                RenderLastSessionCard(_lastSession);
            }
            else
            {
                LastSessionCard.Visibility = Visibility.Collapsed;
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
            AddTip("→", "Thermal & fan tools (ThrottleStop, MSI Afterburner, RTSS, FrameForge, FanControl, GHelper) are Stage-1 Protected — never frozen or EcoQoS-throttled.");
            AddTip("→", "Need instant recovery in-game? Press Ctrl + Alt + Shift + R anytime — handled by the 1.5 MB native tray shield.");
        }

        private void RenderLastSessionCard(SessionReport s)
        {
            LastSessionCard.Visibility = Visibility.Visible;
            var verdict = string.IsNullOrWhiteSpace(s.BottleneckVerdict) ? "Balanced / Clean" : s.BottleneckVerdict;
            var vKey = verdict.Contains("Thermal", StringComparison.OrdinalIgnoreCase) || verdict.Contains("RAM", StringComparison.OrdinalIgnoreCase)
                ? "Warn"
                : verdict.Contains("Balanced", StringComparison.OrdinalIgnoreCase) ? "Accent" : "Azure";
            var vBrush = (Brush)FindResource(vKey);
            SessionVerdictText.Text = verdict;
            SessionVerdictText.Foreground = vBrush;
            SessionVerdictPill.BorderBrush = vBrush;

            var mins = s.DurationSecs / 60;
            var secs = s.DurationSecs % 60;
            SessionMetaText.Text = $"{s.TargetName}  ·  {s.Tier}  ·  {mins}m {secs:00}s";

            SessMemMetric.Text = $"+{s.RamReclaimedMb} MB / +{s.VramReclaimedMb} MB";
            SessCpuMetric.Text = $"{s.BackgroundCpuPercentBefore:F1}% → {s.BackgroundCpuPercentDuring:F1}%";
            SessFaultMetric.Text = $"{s.HardPageFaultsPerSecAvg:F1}/s  ·  {s.MidSessionStandbyPurges}x";

            var timerStr = s.ActualTimerResolutionMs > 0 ? $"{s.ActualTimerResolutionMs:F2} ms" : "n/a";
            var thermStr = s.ThermalGuardTriggered
                ? "Guard stepped down"
                : (s.PeakCpuTempC.HasValue ? $"{s.PeakCpuTempC.Value:F0}°C CPU" : "Normal");
            SessTimerMetric.Text = $"{timerStr} · {thermStr}";

            SessionAdviceList.Children.Clear();
            foreach (var tip in s.BottleneckAdvice)
            {
                SessionAdviceList.Children.Add(new TextBlock
                {
                    Style = (Style)FindResource("MutedT"),
                    FontSize = 12.5,
                    Margin = new Thickness(0, 2, 0, 2),
                    Text = "•  " + tip
                });
            }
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
                trackBtn.IsEnabled = false;
                trackBtn.Content = "Analyzing…";
                AnalyzeBanner.Visibility = Visibility.Visible;
                AnalyzeBannerText.Text = $"Deep-analyzing '{d.Name}' (crawling all binaries, PE imports, Authenticode signers, Windows services & kernel anti-cheat drivers)…";
                try
                {
                    var msg = await _client.AddManualExeAsync(d.Name, d.ExePath, _selectedTier, d.LauncherStubs);
                    _profiles = await _client.GetProfilesAsync();
                    RenderGames();
                    await RefreshAuditAsync(silent: true);
                    Toast(msg);
                }
                finally
                {
                    AnalyzeBanner.Visibility = Visibility.Collapsed;
                }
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
            var outer = new StackPanel();
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new StackPanel { Margin = new Thickness(0, 0, 16, 0) };
            var titleRow = new StackPanel { Orientation = Orientation.Horizontal };
            titleRow.Children.Add(new TextBlock { Text = p.DisplayName, FontSize = 16, FontWeight = FontWeights.SemiBold });
            titleRow.Children.Add(MakePillBadge(p.Tier, "Accent"));
            if (p.Shield != null)
            {
                bool hardSafe = string.Equals(p.Shield.SafetyPosture, "AntiCheatHardSafe", StringComparison.OrdinalIgnoreCase);
                titleRow.Children.Add(MakePillBadge(hardSafe ? "Anti-Cheat Hard-Safe" : "Genome Shielded", hardSafe ? "Accent" : "Azure"));
                titleRow.Children.Add(MakePillBadge(p.Shield.DetectedStore, "Muted"));
            }
            left.Children.Add(titleRow);
            left.Children.Add(new TextBlock { Style = (Style)FindResource("MonoT"), Margin = new Thickness(0, 5, 0, 0), Text = p.ExePath ?? p.ExeName });
            if (p.Shield != null)
            {
                var s = p.Shield;
                var acNote = s.DetectedAntiCheats.Count > 0 ? string.Join(" · ", s.DetectedAntiCheats) : "No kernel anti-cheat detected";
                left.Children.Add(new TextBlock
                {
                    Style = (Style)FindResource("MutedT"),
                    FontSize = 12,
                    Margin = new Thickness(0, 4, 0, 0),
                    Text = $"{s.DetectedEngine}  ·  {s.ExecutablesFound} EXEs, {s.DriversFound} drivers, {s.ShieldedServices.Count} services shielded ({s.FilesScanned:N0} files scanned in {s.AnalysisDurationMs} ms)"
                });
                left.Children.Add(new TextBlock
                {
                    Style = (Style)FindResource("MutedT"),
                    FontSize = 11.5,
                    Foreground = (Brush)FindResource(s.DetectedAntiCheats.Count > 0 ? "Accent" : "Muted"),
                    Margin = new Thickness(0, 2, 0, 0),
                    Text = "Shield Intelligence: " + acNote
                });
            }
            else if (p.LauncherStubs.Count > 0)
            {
                left.Children.Add(new TextBlock { Style = (Style)FindResource("MutedT"), FontSize = 12, Margin = new Thickness(0, 3, 0, 0), Text = "Launcher stubs: " + p.StubSummary });
            }

            var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            // Deep Analyze / Re-analyze button
            if (!string.IsNullOrWhiteSpace(p.ExePath))
            {
                var analyzeBtn = new Button
                {
                    Style = (Style)FindResource("Small"),
                    Content = p.Shield != null ? "Re-analyze" : "Deep Analyze",
                    Margin = new Thickness(0, 0, 8, 0),
                    BorderBrush = (Brush)FindResource("Azure"),
                    Foreground = (Brush)FindResource("Azure")
                };
                analyzeBtn.Click += async (_, _) =>
                {
                    analyzeBtn.IsEnabled = false;
                    analyzeBtn.Content = "Analyzing…";
                    AnalyzeBanner.Visibility = Visibility.Visible;
                    AnalyzeBannerText.Text = $"Running 7-Phase Deep Game Genome Analysis on '{p.DisplayName}'…";
                    try
                    {
                        var manifest = await _client.AnalyzeGameAsync(p.DisplayName, p.ExePath, saveToProfile: true, tier: p.Tier);
                        _profiles = await _client.GetProfilesAsync();
                        RenderGames();
                        await RefreshAuditAsync(silent: true);
                        if (manifest != null)
                            Toast($"Shielded '{p.DisplayName}': {manifest.ExecutablesFound} EXEs, {manifest.DriversFound} drivers, {manifest.ShieldedServices.Count} services ({manifest.SafetyPosture}).");
                        else
                            Toast($"Could not analyze '{p.DisplayName}'.");
                    }
                    finally
                    {
                        AnalyzeBanner.Visibility = Visibility.Collapsed;
                    }
                };
                actions.Children.Add(analyzeBtn);

                bool alreadyGpu = _winState.HighPerfGpuExes.Any(x => string.Equals(x, p.ExePath, StringComparison.OrdinalIgnoreCase));
                var gpuBtn = new Button
                {
                    Style = (Style)FindResource("Small"),
                    Content = alreadyGpu ? "Discrete GPU ✓" : "Force Discrete GPU",
                    Margin = new Thickness(0, 0, 8, 0),
                    BorderBrush = alreadyGpu ? (Brush)FindResource("Accent") : (Brush)FindResource("Line2"),
                    Foreground = alreadyGpu ? (Brush)FindResource("Accent") : (Brush)FindResource("Text")
                };
                gpuBtn.Click += async (_, _) =>
                {
                    var msg = SystemScanner.SetHighPerfGpuDirect(p.ExePath);
                    _ = await _client.SetHighPerfGpuAsync(p.ExePath);
                    _winState = SystemScanner.ReadWindowsOptimizerState();
                    RenderGames();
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
                await RefreshAuditAsync(silent: true);
                Toast($"Removed '{p.DisplayName}'.");
            };
            actions.Children.Add(delBtn);

            Grid.SetColumn(actions, 1);
            g.Children.Add(left);
            g.Children.Add(actions);
            outer.Children.Add(g);

            // Expandable Blueprint Summary showing EVERY shielded EXE, driver, service & verified signer!
            if (p.Shield != null)
            {
                var exp = new Expander
                {
                    Header = $"View Immutable Shield Blueprint ({p.Shield.ExecutablesFound} EXEs · {p.Shield.DriversFound} drivers · {p.Shield.ShieldedServices.Count} services · {p.Shield.ShieldedSigners.Count} signers)",
                    Foreground = (Brush)FindResource("Muted"),
                    FontSize = 12,
                    Margin = new Thickness(0, 10, 0, 0)
                };
                var det = new StackPanel { Margin = new Thickness(8, 8, 0, 2) };
                void AddDetailLine(string label, string val)
                {
                    if (string.IsNullOrWhiteSpace(val)) return;
                    det.Children.Add(new TextBlock
                    {
                        Style = (Style)FindResource("MonoT"),
                        FontSize = 11.5,
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, 2, 0, 2),
                        Text = $"{label}: {val}"
                    });
                }
                AddDetailLine("Install Root", p.Shield.InstallRoot);
                AddDetailLine("Shielded EXEs", string.Join(", ", p.Shield.ShieldedExecutables));
                AddDetailLine("Kernel Drivers", p.Shield.ShieldedDrivers.Count > 0 ? string.Join(", ", p.Shield.ShieldedDrivers) : "None");
                AddDetailLine("Shielded Services", p.Shield.ShieldedServices.Count > 0 ? string.Join(", ", p.Shield.ShieldedServices) : "None");
                AddDetailLine("Verified Signers", p.Shield.ShieldedSigners.Count > 0 ? string.Join(", ", p.Shield.ShieldedSigners) : "None");
                AddDetailLine("Launcher Stubs", p.LauncherStubs.Count > 0 ? string.Join(", ", p.LauncherStubs) : "Direct launch");
                exp.Content = det;
                outer.Children.Add(exp);
            }

            return new Border { Style = (Style)FindResource("Card"), Margin = new Thickness(0, 0, 0, 10), Padding = new Thickness(20, 15, 20, 15), Child = outer };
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
            OptMouseAccelOff.IsChecked = _winState.MouseAccelDisabled;
            OptMouseAccelDetail.Text = _winState.MouseAccelDisabled
                ? "Disabled ✓  1:1 raw linear cursor movement active."
                : "Currently ENABLED in Windows — disabling removes variable pointer acceleration for consistent aim.";
            OptWindowedOpt.IsChecked = _winState.WindowedGamesOptimized;
            OptSteamWebRow.Visibility = _winState.SteamInstalled ? Visibility.Visible : Visibility.Collapsed;
            if (_winState.SteamInstalled)
            {
                OptSteamWeb.IsChecked = _winState.SteamWebHelperOptimized;
                OptSteamWebDetail.Text = _winState.SteamWebHelperOptimized
                    ? "Optimized ✓  Steam Chromium GPU acceleration off (lower idle RAM & VRAM; Store/Chat intact)."
                    : "Default Steam Chromium GPU acceleration is ON — enabling cuts steamwebhelper.exe idle RAM/VRAM.";
            }
            OptEdgeOff.IsChecked = _winState.EdgeBackgroundDisabled;

            if (_lastDiagnostics != null) RenderCachesList(_lastDiagnostics);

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
                    Toast(await _client.ApplyConfigPresetAsync(p.GameId, "OptimizedQuality", p.ConfigPath));
                    _presets = await _client.GetConfigPresetsAsync();
                    RenderOptimizer();
                };
                var maxBtn = new Button { Style = (Style)FindResource("Ghost"), Content = "Low-End Max FPS", Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(14, 9, 14, 9) };
                maxBtn.Click += async (_, _) =>
                {
                    Toast(await _client.ApplyConfigPresetAsync(p.GameId, "LowEndMaxFps", p.ConfigPath));
                    _presets = await _client.GetConfigPresetsAsync();
                    RenderOptimizer();
                };
                btns.Children.Add(qBtn);
                btns.Children.Add(maxBtn);
                var revBtn = new Button { Style = (Style)FindResource("Small"), Content = "Revert", IsEnabled = p.BackupExists };
                revBtn.Click += async (_, _) =>
                {
                    Toast(await _client.RevertConfigPresetAsync(p.GameId, p.ConfigPath));
                    _presets = await _client.GetConfigPresetsAsync();
                    RenderOptimizer();
                };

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
            SafetyTitle.Text = $"{gb:F1} GB reclaimable across {report.FreezeCount} safe bloat processes";
            SafetySub.Text = $"Zero-Handle scan of {report.TotalProcesses} live processes in {report.ScanDurationMs} ms · {report.ProtectedCount} live protected + {report.StaticShields.Count} immutable game/anti-cheat shields · {report.ThrottleCount} throttled.";

            // Anti-Cheat Hard-Safe Live Banner
            HardSafeBanner.Visibility = Visibility.Visible;
            if (report.AntiCheatHardSafeActive)
            {
                HardSafeTitle.Text = "ANTI-CHEAT HARD-SAFE MODE ACTIVE";
                var acList = report.ActiveAntiCheatsDetected.Count > 0
                    ? "Active kernel anti-cheat detected: " + string.Join(", ", report.ActiveAntiCheatsDetected) + " · "
                    : "";
                HardSafeBody.Text = acList + "0 OpenProcess handles on games/anti-cheats · 0 SeDebugPrivilege · 0 global memory strip · 0 WFP blocks · 0 CoD file access.";
            }
            else
            {
                HardSafeTitle.Text = "ZERO-HANDLE ANTI-CHEAT SHIELD READY";
                HardSafeBody.Text = "No SeDebugPrivilege · No global MemoryEmptyWorkingSets · No WFP default-block · No Call of Duty file access · Automatically locks into Hard-Safe when any kernel anti-cheat runs.";
            }

            RenderHero();
            RenderMachineTips();
            RenderAuditRows();
            if (!silent) Toast($"Audit finished in {report.ScanDurationMs} ms — {gb:F1} GB reclaimable.");
        }

        private void RenderAuditRows()
        {
            AuditRows.Children.Clear();
            StaticShieldRows.Children.Clear();
            if (_lastAudit == null) return;

            var q = (AuditSearch.Text ?? "").Trim();

            // 1. Render Immutable Static Game & Anti-Cheat Shields (ALWAYS visible on All & Protected tabs even when games are closed!)
            bool showStatic = _auditFilter == "All" || _auditFilter == "Protected";
            var filteredShields = showStatic
                ? _lastAudit.StaticShields
                    .Where(s => string.IsNullOrEmpty(q)
                        || s.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || s.Category.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || s.SourceGame.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || s.Detail.Contains(q, StringComparison.OrdinalIgnoreCase))
                    .ToList()
                : new List<StaticShieldEntry>();

            StaticShieldsCard.Visibility = filteredShields.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            if (filteredShields.Count > 0)
            {
                StaticShieldsHeader.Text = $"IMMUTABLE GAME & ANTI-CHEAT SHIELDS ({filteredShields.Count} ALWAYS PROTECTED — EVEN WHEN GAME IS CLOSED)";
                foreach (var s in filteredShields)
                {
                    var row = new Grid { Margin = new Thickness(4, 4, 4, 4) };
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(110) });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(240) });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
                    row.ColumnDefinitions.Add(new ColumnDefinition());

                    var catPill = MakePillBadge(s.Category, s.Category == "Anti-Cheat" || s.Category == "Kernel Driver" ? "Accent" : "Azure");
                    catPill.Margin = new Thickness(0);
                    catPill.HorizontalAlignment = HorizontalAlignment.Left;

                    var nameTxt = new TextBlock { Text = s.Name, FontWeight = FontWeights.SemiBold, FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
                    var gameTxt = new TextBlock { Text = s.SourceGame, Style = (Style)FindResource("MonoT"), FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
                    var detTxt = new TextBlock { Text = s.Detail, Style = (Style)FindResource("MutedT"), FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };

                    Grid.SetColumn(nameTxt, 1);
                    Grid.SetColumn(gameTxt, 2);
                    Grid.SetColumn(detTxt, 3);
                    row.Children.Add(catPill);
                    row.Children.Add(nameTxt);
                    row.Children.Add(gameTxt);
                    row.Children.Add(detTxt);

                    StaticShieldRows.Children.Add(row);
                    StaticShieldRows.Children.Add(new Border { Height = 1, Background = (Brush)FindResource("Line"), Opacity = 0.55 });
                }
            }

            // 2. Render ALL live processes (no 120-row cutoff hiding protected processes!)
            var filtered = _lastAudit.Entries
                .Where(e => _auditFilter == "All"
                    || (_auditFilter == "Protected" && (e.Bucket == "Protected" || e.Bucket == "Target"))
                    || string.Equals(e.Bucket, _auditFilter, StringComparison.OrdinalIgnoreCase))
                .Where(e => string.IsNullOrEmpty(q)
                    || e.ExeName.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || e.Reason.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || (e.Signer != null && e.Signer.Contains(q, StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(e => e.Bucket == "Freeze")
                .ThenByDescending(e => e.WorkingSetMb)
                .Take(500)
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
            PageDiagnostics.Visibility = tag == "Diagnostics" ? Visibility.Visible : Visibility.Collapsed;
            PageSafety.Visibility = tag == "Safety" ? Visibility.Visible : Visibility.Collapsed;
            PageSettings.Visibility = tag == "Settings" ? Visibility.Visible : Visibility.Collapsed;
            Scroller.ScrollToTop();
            if (tag == "Home") _ = PollLiveTelemetryAsync();
            if (tag == "Diagnostics" && _lastDiagnostics == null) _ = RefreshDiagnosticsAndErrorsAsync(silent: true);
            if (tag == "Optimizer" && _lastDiagnostics == null) _ = RefreshDiagnosticsOnlySilentAsync();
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

            TrackAllBtn.IsEnabled = false;
            AnalyzeBanner.Visibility = Visibility.Visible;
            try
            {
                int idx = 0;
                foreach (var d in untracked)
                {
                    idx++;
                    AnalyzeBannerText.Text = $"[{idx}/{untracked.Count}] Deep-analyzing '{d.Name}' (crawling install tree, PE imports, signers, services & kernel anti-cheat drivers)…";
                    await _client.AddManualExeAsync(d.Name, d.ExePath, _selectedTier, d.LauncherStubs);
                }

                _profiles = await _client.GetProfilesAsync();
                RenderGames();
                await RefreshAuditAsync(silent: true);
                Toast($"Deep-analyzed & shielded {untracked.Count} installed game{(untracked.Count == 1 ? "" : "s")}.");
            }
            finally
            {
                AnalyzeBanner.Visibility = Visibility.Collapsed;
                TrackAllBtn.IsEnabled = true;
            }
        }

        private async void RescanGames_Click(object s, RoutedEventArgs e)
        {
            _detectedGames = await Task.Run(SystemScanner.DiscoverInstalledGames);
            RenderGames();
            Toast($"Found {_detectedGames.Count} installed game{(_detectedGames.Count == 1 ? "" : "s")} across Steam, Battle.net, Epic, Riot, Xbox, EA & Ubisoft.");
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

            AnalyzeBanner.Visibility = Visibility.Visible;
            AnalyzeBannerText.Text = $"Deep-analyzing '{name}' (7-phase genome scan: binaries, PE imports, Authenticode signers, services & drivers)…";
            try
            {
                var msg = await _client.AddManualExeAsync(name, path, _selectedTier, stubs);
                ManualAddCard.Visibility = Visibility.Collapsed;
                _profiles = await _client.GetProfilesAsync();
                RenderGames();
                await RefreshAuditAsync(silent: true);
                Toast(msg);
            }
            finally
            {
                AnalyzeBanner.Visibility = Visibility.Collapsed;
            }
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
                await PollLiveTelemetryAsync();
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
            RenderMachineTips();
            Toast(msg);
        }

        private void OptMouseAccelOff_Click(object s, RoutedEventArgs e)
        {
            bool disable = OptMouseAccelOff.IsChecked == true;
            var msg = SystemScanner.SetMouseAccelerationDisabled(disable);
            _winState = SystemScanner.ReadWindowsOptimizerState();
            RenderOptimizer();
            Toast(msg);
        }

        private void OptWindowedOpt_Click(object s, RoutedEventArgs e)
        {
            bool enable = OptWindowedOpt.IsChecked == true;
            var msg = SystemScanner.SetWindowedGamesOptimized(enable);
            _winState = SystemScanner.ReadWindowsOptimizerState();
            RenderOptimizer();
            Toast(msg);
        }

        private void OptSteamWeb_Click(object s, RoutedEventArgs e)
        {
            bool opt = OptSteamWeb.IsChecked == true;
            var msg = SystemScanner.SetSteamWebHelperOptimized(opt);
            _winState = SystemScanner.ReadWindowsOptimizerState();
            RenderOptimizer();
            Toast(msg);
        }

        private void OptEdgeOff_Click(object s, RoutedEventArgs e)
        {
            bool disable = OptEdgeOff.IsChecked == true;
            var msg = SystemScanner.SetEdgeBackgroundDisabled(disable);
            _winState = SystemScanner.ReadWindowsOptimizerState();
            RenderOptimizer();
            Toast(msg);
        }

        // ---- Safe Shader & Temp Cache Cleaner ----
        private async void ScanCaches_Click(object s, RoutedEventArgs e)
        {
            Toast("Measuring GPU shader & temp caches…");
            await RefreshDiagnosticsOnlySilentAsync();
            if (_lastDiagnostics != null)
                Toast($"Found {_lastDiagnostics.TotalCleanableCacheMb} MB across GPU shader & stale temp caches.");
        }

        private async void CleanCaches_Click(object s, RoutedEventArgs e)
        {
            if (_cacheCleaning) return;
            _cacheCleaning = true;
            CleanCachesBtn.IsEnabled = false;
            CleanCachesBtn.Content = "Cleaning…";
            try
            {
                var rep = await _client.CleanShaderCachesAsync();
                await RefreshDiagnosticsOnlySilentAsync();
                if (rep != null)
                    Toast($"Cleaned {rep.FreedMb} MB ({rep.FilesDeleted} files deleted, {rep.SkippedLocked} in-use skipped) in {rep.DurationMs} ms.");
                else
                    Toast("Could not run shader cache cleaner.");
            }
            finally
            {
                CleanCachesBtn.IsEnabled = true;
                CleanCachesBtn.Content = "Clean caches";
                _cacheCleaning = false;
            }
        }

        private void RenderCachesList(PcDiagnosticsReport diag)
        {
            CachesList.Children.Clear();
            CacheSummarySub.Text = diag.TotalCleanableCacheMb > 0
                ? $"{diag.TotalCleanableCacheMb} MB measured across NVIDIA/DirectX/AMD shader caches & stale Temp — symlink-guarded, never touches games or saves."
                : "All verified GPU shader & stale temp caches are clean (0 MB).";

            foreach (var c in diag.Caches)
            {
                var row = new Grid { Margin = new Thickness(0, 4, 0, 4) };
                row.ColumnDefinitions.Add(new ColumnDefinition());
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var left = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
                left.Children.Add(new TextBlock { Text = c.Name, FontWeight = FontWeights.SemiBold, FontSize = 13 });
                var userProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                var displayPath = !string.IsNullOrEmpty(userProf) && c.Path.StartsWith(userProf, StringComparison.OrdinalIgnoreCase)
                    ? "%USERPROFILE%" + c.Path[userProf.Length..]
                    : c.Path;
                left.Children.Add(new TextBlock { Style = (Style)FindResource("MonoT"), FontSize = 11, Text = displayPath });

                var sz = new TextBlock
                {
                    Text = c.Exists ? $"{c.SizeMb} MB ({c.FileCount} files)" : "Not present",
                    Style = (Style)FindResource("MonoT"),
                    Foreground = (Brush)FindResource(c.SizeMb >= 250 ? "Warn" : (c.Exists ? "Accent" : "Muted")),
                    VerticalAlignment = VerticalAlignment.Center
                };
                Grid.SetColumn(sz, 1);
                row.Children.Add(left);
                row.Children.Add(sz);
                CachesList.Children.Add(row);
                CachesList.Children.Add(new Border { Height = 1, Background = (Brush)FindResource("Line"), Opacity = 0.55 });
            }
        }

        // ---- Deep PC Gaming Diagnostics, Latency Probe & Windows Errors ----
        private async Task RefreshDiagnosticsOnlySilentAsync()
        {
            var diag = await _client.RunPcDiagnosticsAsync();
            if (diag == null) return;
            EnrichInteractiveDisplays(diag);
            _lastDiagnostics = diag;
            RenderDiagnostics(diag);
            RenderCachesList(diag);
        }

        private async Task RefreshDiagnosticsAndErrorsAsync(bool silent = false)
        {
            if (_diagLoading) return;
            _diagLoading = true;
            RescanDiagBtn.IsEnabled = false;
            RescanDiagBtn.Content = "Scanning…";
            try
            {
                var dTask = _client.RunPcDiagnosticsAsync();
                var eTask = _client.GetWindowsErrorsAsync(14);
                await Task.WhenAll(dTask, eTask);

                if (dTask.Result != null)
                {
                    EnrichInteractiveDisplays(dTask.Result);
                    _lastDiagnostics = dTask.Result;
                    RenderDiagnostics(dTask.Result);
                    RenderCachesList(dTask.Result);
                }
                if (eTask.Result != null)
                {
                    _lastWinErrors = eTask.Result;
                    RenderWindowsErrors(eTask.Result);
                }

                if (!silent && _lastDiagnostics != null)
                    Toast($"Diagnostics finished in {_lastDiagnostics.ScanDurationMs} ms — {_lastDiagnostics.OkCount} OK, {_lastDiagnostics.WarningCount} worth checking.");
            }
            finally
            {
                RescanDiagBtn.IsEnabled = true;
                RescanDiagBtn.Content = "Rescan PC";
                _diagLoading = false;
            }
        }

        private static void EnrichInteractiveDisplays(PcDiagnosticsReport diag)
        {
            if (diag.Checks.Any(c => string.Equals(c.Id, "display_hz", StringComparison.OrdinalIgnoreCase)))
                return;
            var disp = SystemScanner.ProbeInteractiveDisplaysCheck();
            if (disp == null) return;
            diag.Checks.Insert(0, disp);
            if (disp.Status == "Warning") diag.WarningCount++;
            else if (disp.Status == "Ok") diag.OkCount++;
            else diag.InfoCount++;
            diag.PlainTextSummary = $"[{(disp.Status == "Warning" ? "WARN" : "OK")}] {disp.Title}: {disp.Value}\n" + diag.PlainTextSummary;
        }

        private void RenderDiagnostics(PcDiagnosticsReport d)
        {
            int issues = d.WarningCount + d.CriticalCount;
            DiagTitle.Text = issues == 0
                ? $"All {d.OkCount} gaming health checks look clean"
                : $"{issues} setting{(issues == 1 ? "" : "s")} worth checking · {d.OkCount} OK";
            DiagSub.Text = $"Read-only hardware & Windows scan completed in {d.ScanDurationMs} ms · {d.Checks.Count} checks · {d.TotalCleanableCacheMb} MB cleanable shader caches · zero game handles.";

            DiagBadge.Visibility = issues > 0 ? Visibility.Visible : Visibility.Collapsed;
            DiagBadgeText.Text = issues.ToString();

            DiagChecksHeader.Text = $"PC GAMING HEALTH CHECK ({d.OkCount} OK · {d.WarningCount} WARN · {d.InfoCount} INFO)";
            DiagChecksList.Children.Clear();

            foreach (var c in d.Checks)
            {
                var row = new Grid { Margin = new Thickness(4, 7, 4, 7) };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(86) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(260) });
                row.ColumnDefinitions.Add(new ColumnDefinition());

                string bKey = c.Status switch
                {
                    "Ok" => "Accent",
                    "Warning" or "Critical" => "Warn",
                    _ => "Azure"
                };
                string bLbl = c.Status switch
                {
                    "Ok" => "OK",
                    "Critical" => "CRIT",
                    "Warning" => "CHECK",
                    _ => "INFO"
                };
                var badge = MakePillBadge(bLbl, bKey);
                badge.Margin = new Thickness(0);
                badge.HorizontalAlignment = HorizontalAlignment.Left;
                badge.VerticalAlignment = VerticalAlignment.Top;

                var mid = new StackPanel { Margin = new Thickness(0, 0, 14, 0) };
                mid.Children.Add(new TextBlock { Text = c.Title, FontWeight = FontWeights.SemiBold, FontSize = 13 });
                mid.Children.Add(new TextBlock { Text = c.Category, Style = (Style)FindResource("MonoT"), FontSize = 11 });

                var right = new StackPanel();
                right.Children.Add(new TextBlock
                {
                    Text = c.Value,
                    FontFamily = (FontFamily)FindResource("Mono"),
                    FontSize = 12.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = (Brush)FindResource(bKey == "Warn" ? "Warn" : "Text"),
                    TextWrapping = TextWrapping.Wrap
                });
                right.Children.Add(new TextBlock
                {
                    Text = c.Detail,
                    Style = (Style)FindResource("MutedT"),
                    FontSize = 11.5,
                    Margin = new Thickness(0, 2, 0, 0)
                });
                if (!string.IsNullOrWhiteSpace(c.Recommendation))
                {
                    right.Children.Add(new TextBlock
                    {
                        Text = "→ " + c.Recommendation,
                        FontSize = 11.5,
                        Foreground = (Brush)FindResource(bKey == "Warn" ? "Warn" : "Accent"),
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, 3, 0, 0)
                    });
                }

                Grid.SetColumn(mid, 1);
                Grid.SetColumn(right, 2);
                row.Children.Add(badge);
                row.Children.Add(mid);
                row.Children.Add(right);

                DiagChecksList.Children.Add(row);
                DiagChecksList.Children.Add(new Border { Height = 1, Background = (Brush)FindResource("Line"), Opacity = 0.6 });
            }
        }

        private void RenderWindowsErrors(WindowsErrorsReport r)
        {
            WinErrorsHeader.Text = $"WINDOWS GAMING ERRORS & STABILITY TIMELINE (LAST {r.LookbackDays} DAYS · {r.TotalEventsMatched} EVENTS · {r.ScanDurationMs} MS)";
            WinErrorsList.Children.Clear();

            if (r.Entries.Count == 0)
            {
                WinErrorsList.Children.Add(new TextBlock
                {
                    Style = (Style)FindResource("MutedT"),
                    Foreground = (Brush)FindResource("Accent"),
                    Margin = new Thickness(8),
                    Text = $"Clean — 0 GPU TDR resets, Blue Screens, WHEA hardware errors, OOM warnings, or app crashes logged in the last {r.LookbackDays} days."
                });
                return;
            }

            foreach (var e in r.Entries)
            {
                var row = new Grid { Margin = new Thickness(4, 7, 4, 7) };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(160) });
                row.ColumnDefinitions.Add(new ColumnDefinition());
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                string bKey = e.Severity == "Critical" ? "Warn" : "Azure";
                var left = new StackPanel();
                var catPill = MakePillBadge(e.Category, bKey);
                catPill.Margin = new Thickness(0);
                catPill.HorizontalAlignment = HorizontalAlignment.Left;
                left.Children.Add(catPill);
                left.Children.Add(new TextBlock
                {
                    Text = e.LatestUtc + " UTC",
                    Style = (Style)FindResource("MonoT"),
                    FontSize = 10.5,
                    Margin = new Thickness(0, 4, 0, 0)
                });

                var mid = new StackPanel { Margin = new Thickness(8, 0, 12, 0) };
                mid.Children.Add(new TextBlock { Text = e.Headline, FontWeight = FontWeights.SemiBold, FontSize = 13, TextWrapping = TextWrapping.Wrap });
                mid.Children.Add(new TextBlock { Text = e.Detail, Style = (Style)FindResource("MutedT"), FontSize = 11.5, Margin = new Thickness(0, 2, 0, 0) });
                mid.Children.Add(new TextBlock
                {
                    Text = "→ " + e.Advice,
                    FontSize = 11.5,
                    Foreground = (Brush)FindResource("Accent"),
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 3, 0, 0)
                });

                var cntPill = MakePillBadge($"{e.Count}x", e.Count >= 3 || e.Severity == "Critical" ? "Warn" : "Muted");
                cntPill.VerticalAlignment = VerticalAlignment.Top;

                Grid.SetColumn(mid, 1);
                Grid.SetColumn(cntPill, 2);
                row.Children.Add(left);
                row.Children.Add(mid);
                row.Children.Add(cntPill);

                WinErrorsList.Children.Add(row);
                WinErrorsList.Children.Add(new Border { Height = 1, Background = (Brush)FindResource("Line"), Opacity = 0.6 });
            }
        }

        private async void RescanDiagnostics_Click(object s, RoutedEventArgs e) => await RefreshDiagnosticsAndErrorsAsync(silent: false);

        private async void RefreshWinErrors_Click(object s, RoutedEventArgs e)
        {
            Toast("Refreshing 14-day Windows Event Log stability timeline…");
            var rep = await _client.GetWindowsErrorsAsync(14);
            if (rep != null)
            {
                _lastWinErrors = rep;
                RenderWindowsErrors(rep);
                Toast($"Found {rep.TotalEventsMatched} stability events across {rep.Entries.Count} group(s) in {rep.ScanDurationMs} ms.");
            }
        }

        private void CopyDiagReport_Click(object s, RoutedEventArgs e)
        {
            if (_lastDiagnostics == null)
            {
                Toast("Run Diagnostics first to copy a summary.");
                return;
            }
            var sb = new System.Text.StringBuilder(_lastDiagnostics.PlainTextSummary);
            if (_lastLatency != null)
            {
                sb.AppendLine();
                sb.AppendLine($"Latency Probe ({_lastLatency.DurationSecs}s): Timer={_lastLatency.TimerResolutionMs:F2} ms | p50={_lastLatency.P50JitterUs:F1} us | p99={_lastLatency.P99JitterUs:F1} us | Max={_lastLatency.MaxJitterUs:F1} us | Stalls>2ms={_lastLatency.StallsOver2000Us} | {_lastLatency.Verdict}");
            }
            if (_lastWinErrors != null)
            {
                sb.AppendLine($"Windows Errors ({_lastWinErrors.LookbackDays}d): {_lastWinErrors.TotalEventsMatched} events ({_lastWinErrors.CriticalGroups} critical groups, {_lastWinErrors.WarningGroups} warning groups)");
            }
            try
            {
                Clipboard.SetText(sb.ToString());
                Toast("Copied privacy-safe PC Diagnostics report to clipboard.");
            }
            catch
            {
                Toast("Could not access clipboard.");
            }
        }

        private async void RunLatency5s_Click(object s, RoutedEventArgs e) => await RunLatencyProbeInteractiveAsync(5);
        private async void RunLatency15s_Click(object s, RoutedEventArgs e) => await RunLatencyProbeInteractiveAsync(15);

        private async Task RunLatencyProbeInteractiveAsync(uint secs)
        {
            if (_latencyRunning) return;
            _latencyRunning = true;
            LatQuickBtn.IsEnabled = false;
            LatDeepBtn.IsEnabled = false;
            LatAdviceText.Text = $"Measuring real OS timer wake-up jitter for {secs} seconds (1.25 ms high-resolution probe, hands-off)…";
            try
            {
                var rep = await _client.RunLatencyProbeAsync(secs);
                if (rep == null)
                {
                    LatAdviceText.Text = "Latency probe could not run.";
                    return;
                }
                _lastLatency = rep;
                LatTimerVal.Text = $"{rep.TimerResolutionMs:F2} ms";
                LatP99Val.Text = $"{rep.P50JitterUs:F0} / {rep.P99JitterUs:F0} µs";
                LatMaxVal.Text = $"{rep.MaxJitterUs:F0} µs";
                LatStallsVal.Text = $"{rep.StallsOver500Us} / {rep.StallsOver2000Us}";
                LatStallsVal.Foreground = (Brush)FindResource(rep.StallsOver2000Us > 0 ? "Warn" : "Accent");

                LatVerdictPill.Visibility = Visibility.Visible;
                LatVerdictText.Text = rep.Verdict;
                var vKey = rep.StallsOver2000Us > 0 ? "Warn" : (rep.TimerResolutionMs > 2.5 ? "Azure" : "Accent");
                LatVerdictText.Foreground = (Brush)FindResource(vKey);
                LatVerdictPill.BorderBrush = (Brush)FindResource(vKey);
                LatAdviceText.Text = $"{rep.Advice} ({rep.SampleCount} samples over {rep.DurationSecs}s)";
                Toast($"Latency probe finished: {rep.Verdict} (p99 {rep.P99JitterUs:F0} µs).");
            }
            finally
            {
                LatQuickBtn.IsEnabled = true;
                LatDeepBtn.IsEnabled = true;
                _latencyRunning = false;
            }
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

        private void SetZeroResourceClose_Click(object s, RoutedEventArgs e)
        {
            bool on = SetZeroResourceClose.IsChecked == true;
            Installer.SetZeroResourceClose(on);
            Toast(on
                ? "Zero-Resource Close enabled: closing this window will also stop ZeroStateCore & tray (0 processes)."
                : "Standard Close enabled: closing this window exits UI to 0% while keeping ZeroStateCore ready for auto-detect.");
        }

        private async void ExitCompletely_Click(object s, RoutedEventArgs e) => await ExecuteZeroResourceExitAsync();

        private async Task ExecuteZeroResourceExitAsync()
        {
            if (_exitingCompletely) return;
            _exitingCompletely = true;

            _statusTimer.Stop();
            _telemetryTimer.Stop();
            BgWaves.StopRendering();
            HeroLogo.StopRendering();
            SideLogo.StopRendering();

            try
            {
                ExitZeroBtn.IsEnabled = false;
                ExitZeroBtn.Content = "Stopping all (0%)…";
            }
            catch { }

            // 1. Cleanly stop ZeroStateCore Windows Service (restores paused services/sessions & stops ETW)
            try { await _client.ShutdownServiceAsync(); } catch { }

            // 2. Gracefully destroy native tray window so NIM_DELETE clears taskbar icon immediately
            await Task.Run(Installer.StopTrayShieldGracefully);

            // 3. Exit Dashboard UI completely — 0 ZeroState* processes, 0.0 MB RAM, 0.0% CPU!
            Environment.Exit(0);
        }

        internal void ShutdownUiOnlyImmediate()
        {
            _exitingCompletely = true;
            _statusTimer.Stop();
            _telemetryTimer.Stop();
            BgWaves.StopRendering();
            HeroLogo.StopRendering();
            SideLogo.StopRendering();
        }

        private async void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
        {
            if (_exitingCompletely) return;

            _statusTimer.Stop();
            _telemetryTimer.Stop();
            BgWaves.StopRendering();
            HeroLogo.StopRendering();
            SideLogo.StopRendering();

            if (Installer.IsZeroResourceCloseEnabled())
            {
                e.Cancel = true;
                await ExecuteZeroResourceExitAsync();
            }
        }

        private async void CorePill_Click(object s, MouseButtonEventArgs e) => await RestartServiceInteractiveAsync();
        private async void RestartService_Click(object s, RoutedEventArgs e) => await RestartServiceInteractiveAsync();

        private async Task RestartServiceInteractiveAsync()
        {
            Toast("Starting ZeroStateCore Windows Service…");

            // First attempt UAC-free direct start (enabled by our Interactive User RP/WP service SDDL).
            bool startedDirect = await Task.Run(Installer.TryStartServiceDirect);
            int code = startedDirect ? 0 : await Elevation.RunAdminActionAsync("restart-service");
            await Task.Delay(500);
            if (code == 0 && SetAutoStart.IsChecked == true)
            {
                var core = Paths.FindCoreExe();
                if (core != null) Installer.StartTrayShield(Path.GetDirectoryName(core)!);
            }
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
                case "Diagnostics": NavDiagnostics.IsChecked = true; break;
                case "Safety": NavSafety.IsChecked = true; break;
                case "Settings": NavSettings.IsChecked = true; break;
            }
        }
    }
}
