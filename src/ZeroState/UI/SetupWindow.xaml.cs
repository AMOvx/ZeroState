using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Microsoft.Win32;
using ZeroState.Core;

namespace ZeroState.UI
{
    public partial class SetupWindow : Window
    {
        private readonly string[] _stepNames = { "Welcome", "Options", "Install", "Finish" };
        private readonly DispatcherTimer _clock = new() { Interval = TimeSpan.FromMilliseconds(250) };
        private bool _installing;
        private string _dir = Paths.InstallDir;
        private DateTime _started;

        public SetupWindow()
        {
            InitializeComponent();
            VersionText.Text = "v" + Installer.Version + "  ·  by AMO";
            DirBox.Text = Paths.InstallDir;
            StartPulse(DetectPulse);
            ShowPage(0);
            Loaded += async (_, _) => await ProbeHardwareAsync();
            _clock.Tick += (_, _) => Elapsed.Text = $"elapsed {(DateTime.Now - _started):mm\\:ss}";
        }

        private static void StartPulse(UIElement e)
        {
            var sc = new ScaleTransform(1, 1, 23, 23);
            e.RenderTransform = sc;
            var a = new DoubleAnimation(0.42, 1.28, TimeSpan.FromSeconds(1.45)) { RepeatBehavior = RepeatBehavior.Forever };
            sc.BeginAnimation(ScaleTransform.ScaleXProperty, a);
            sc.BeginAnimation(ScaleTransform.ScaleYProperty, a);
            e.BeginAnimation(OpacityProperty, new DoubleAnimation(0.9, 0, TimeSpan.FromSeconds(1.45)) { RepeatBehavior = RepeatBehavior.Forever });
        }

        private async Task ProbeHardwareAsync()
        {
            var identity = await Task.Run(HardwareProbe.ReadMachineIdentity);
            if (!IsLoaded) return;

            DetectTitle.Text = identity.CpuName;
            DetectSub.Text = $"{identity.GpuName}{(string.IsNullOrEmpty(identity.RamLabel) ? "" : "  ·  " + identity.RamLabel)}  ·  probing topology…";

            var client = new ZeroStateClient();
            var hw = await client.GetHardwareSummaryAsync();
            if (!IsLoaded) return;

            if (hw != null)
            {
                string ff = hw.FormFactor == "Laptop"
                    ? (hw.OnAcPower ? $"Laptop · AC Online{(hw.BatteryPercent.HasValue ? $" ({hw.BatteryPercent}%)" : "")}" : "Laptop · On Battery")
                    : "Desktop PC";
                DetectSub.Text = $"{identity.GpuName}  ·  {ff}  ·  {hw.PhysicalCoreCount}C/{hw.LogicalCoreCount}T";
            }
            else
            {
                DetectSub.Text = $"{identity.GpuName}{(string.IsNullOrEmpty(identity.RamLabel) ? "" : "  ·  " + identity.RamLabel)}  ·  ready to calibrate";
            }

            DetectPulse.BeginAnimation(OpacityProperty, null);
            DetectPulse.Opacity = 0.92;
        }

        private void ShowPage(int i)
        {
            var pages = new FrameworkElement[] { PWelcome, POptions, PInstall, PFinish };
            for (int p = 0; p < pages.Length; p++)
            {
                if (p == i)
                {
                    pages[p].Visibility = Visibility.Visible;
                    var tt = new TranslateTransform(0, 14);
                    pages[p].RenderTransform = tt;
                    tt.BeginAnimation(TranslateTransform.YProperty,
                        new DoubleAnimation(14, 0, TimeSpan.FromMilliseconds(280)) { EasingFunction = new CubicEase() });
                    pages[p].BeginAnimation(OpacityProperty,
                        new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(280)));
                }
                else
                {
                    pages[p].Visibility = Visibility.Collapsed;
                }
            }

            Steps.Children.Clear();
            for (int s = 0; s < _stepNames.Length; s++)
            {
                Steps.Children.Add(new TextBlock
                {
                    Text = _stepNames[s],
                    FontSize = 12,
                    Margin = new Thickness(7, 0, 7, 0),
                    Foreground = s == i ? (Brush)FindResource("Accent")
                               : s < i ? (Brush)FindResource("Text")
                               : (Brush)FindResource("Muted"),
                    FontWeight = s == i ? FontWeights.SemiBold : FontWeights.Normal
                });
                if (s < _stepNames.Length - 1)
                {
                    Steps.Children.Add(new TextBlock
                    {
                        Text = "—",
                        Foreground = (Brush)FindResource("Line2"),
                        FontSize = 12
                    });
                }
            }
        }

        private void Min_Click(object s, RoutedEventArgs e) => WindowState = WindowState.Minimized;

        private void Close_Click(object s, RoutedEventArgs e)
        {
            if (_installing && MessageBox.Show(this, "ZeroState setup is still running. Quit anyway?", "ZeroState", MessageBoxButton.YesNo) != MessageBoxResult.Yes)
                return;
            Close();
        }

        private void ToOptions_Click(object s, RoutedEventArgs e) => ShowPage(1);
        private void Back_Click(object s, RoutedEventArgs e) => ShowPage(0);

        private void Browse_Click(object s, RoutedEventArgs e)
        {
            var dlg = new OpenFolderDialog
            {
                Title = "Select ZeroState install location",
                InitialDirectory = Directory.Exists(DirBox.Text) ? DirBox.Text : Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
            };
            if (dlg.ShowDialog(this) == true)
            {
                DirBox.Text = dlg.FolderName.EndsWith("ZeroState", StringComparison.OrdinalIgnoreCase)
                    ? dlg.FolderName
                    : Path.Combine(dlg.FolderName, "ZeroState");
            }
        }

        // ---- Install flow with wave-to-ZeroState visual collapse ----

        private sealed class StepRow
        {
            public required TextBlock Icon { get; init; }
            public required TextBlock Label { get; init; }
            public required TextBlock Detail { get; init; }
        }

        private StepRow AddRow(string label)
        {
            var g = new Grid { Margin = new Thickness(0, 5, 0, 5) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(28) });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            var r = new StepRow
            {
                Icon = new TextBlock { Text = "·", FontFamily = (FontFamily)FindResource("Mono"), Foreground = (Brush)FindResource("Muted"), FontSize = 14 },
                Label = new TextBlock { Text = label, Foreground = (Brush)FindResource("Muted") },
                Detail = new TextBlock { Style = (Style)FindResource("MonoT"), Margin = new Thickness(0, 2, 0, 0) }
            };
            var sp = new StackPanel();
            sp.Children.Add(r.Label);
            sp.Children.Add(r.Detail);
            Grid.SetColumn(sp, 1);
            g.Children.Add(r.Icon);
            g.Children.Add(sp);
            StepList.Children.Add(g);
            return r;
        }

        private void MarkActive(StepRow r)
        {
            r.Icon.Text = "◌";
            r.Icon.Foreground = (Brush)FindResource("Accent");
            r.Label.Foreground = (Brush)FindResource("Text");
            r.Icon.BeginAnimation(OpacityProperty, new DoubleAnimation(1, 0.3, TimeSpan.FromSeconds(0.5))
            {
                AutoReverse = true,
                RepeatBehavior = RepeatBehavior.Forever
            });
        }

        private void MarkDone(StepRow r, bool ok, string? detail = null)
        {
            r.Icon.BeginAnimation(OpacityProperty, null);
            r.Icon.Opacity = 1;
            r.Icon.Text = ok ? "✓" : "!";
            r.Icon.Foreground = (Brush)FindResource(ok ? "Accent" : "Warn");
            if (detail != null) r.Detail.Text = detail;
        }

        private void SetProgress(double v, string? title = null, string? detail = null)
        {
            double clamped = Math.Clamp(v, 0.0, 1.0);
            Progress.Value = clamped;
            Waves.ZeroProgress = clamped;
            RightWaves.ZeroProgress = clamped;
            Logo.ZeroProgress = clamped;
            Percent.Text = $"{clamped * 100:0}%";
            if (title != null) StepTitle.Text = title;
            if (detail != null) StepDetail.Text = detail;
        }

        private async void Install_Click(object sender, RoutedEventArgs e)
        {
            _dir = DirBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(_dir)) _dir = Paths.InstallDir;

            bool wantService = OptService.IsChecked == true;
            bool wantGuard = OptGuard.IsChecked == true;
            bool wantDesktop = OptDesktop.IsChecked == true;

            _installing = true;
            _started = DateTime.Now;
            _clock.Start();
            StepList.Children.Clear();
            ShowPage(2);

            var rCopy = AddRow("Install ZeroState & Core Engine");
            var rBase = AddRow("Capture Windows baseline snapshot");
            var rSvc = AddRow("Register ZeroStateCore service");
            var rGuard = AddRow("Register boot & crash guard");
            var rReg = AddRow("Shortcuts & Apps & features");

            try
            {
                MarkActive(rCopy);
                SetProgress(0.08, "Installing ZeroState", _dir);
                await Task.Run(() => Installer.CopyAppAndAssets(_dir));
                await Task.Delay(260);
                MarkDone(rCopy, true, "ZeroState.exe · ZeroStateCore.exe · guide");
                SetProgress(0.28);

                MarkActive(rBase);
                SetProgress(0.36, "Capturing baseline", "Saving power plan & active services for ACID rollback");
                await Task.Run(() => Installer.CaptureBaseline(_dir));
                await Task.Delay(240);
                MarkDone(rBase, true, Paths.BaselinePath);
                SetProgress(0.52);

                MarkActive(rSvc);
                if (wantService)
                {
                    SetProgress(0.60, "Installing core service", "Configuring ETW kernel listener & SCM recovery");
                    var (svcOk, svcDetail) = await Task.Run(() => Installer.InstallAndStartService(_dir));
                    MarkDone(rSvc, svcOk, svcDetail);
                }
                else
                {
                    MarkDone(rSvc, false, "skipped · can be enabled later in Settings");
                }
                SetProgress(0.76);

                MarkActive(rGuard);
                if (wantGuard)
                {
                    SetProgress(0.82, "Arming boot guard", "Registering ZeroStateBootGuard startup task");
                    bool ok = await Task.Run(() => Installer.InstallBootGuardTask(_dir));
                    MarkDone(rGuard, ok, ok ? "Task Scheduler ONSTART · SYSTEM" : "could not register task");
                }
                else
                {
                    MarkDone(rGuard, false, "skipped");
                }
                SetProgress(0.90);

                MarkActive(rReg);
                SetProgress(0.94, "Final touches", "Creating shortcuts & Windows uninstaller entry");
                await Task.Run(() =>
                {
                    var exe = Path.Combine(_dir, "ZeroState.exe");
                    Installer.CreateShortcut(Installer.StartMenuLink, exe);
                    if (wantDesktop) Installer.CreateShortcut(Installer.DesktopLink, exe);
                    Installer.RegisterAppsAndFeatures(_dir);
                });
                MarkDone(rReg, true, "Start Menu" + (wantDesktop ? " · Desktop" : "") + " · Apps & features");

                SetProgress(1.0, "ZeroState reached.", "All systems quiet and ready.");
                Hint.Text = "0.0% noise · absolute stillness";
                Progress.Busy = false;
                await Task.Delay(650);
                ShowPage(3);
            }
            catch (Exception ex)
            {
                Paths.WriteLog("setup failed: " + ex);
                StepTitle.Text = "Setup hit a problem";
                StepDetail.Text = ex.Message + "   (see " + Paths.LogPath + ")";
                Hint.Text = "check log for details";
                Progress.Busy = false;
            }
            finally
            {
                _installing = false;
                _clock.Stop();
            }
        }

        private void Finish_Click(object sender, RoutedEventArgs e)
        {
            var uiExe = Path.Combine(_dir, "ZeroState.exe");
            var coreExe = Path.Combine(_dir, "ZeroStateCore.exe");
            var guideHtml = Path.Combine(_dir, "guide", "index.html");
            try
            {
                bool auto = FinAuto.IsChecked == true;
                Installer.SetAutoStart(auto, coreExe);
                // NOTE: Do NOT launch tray directly while elevated (High IL blocks UIPI WM_CLOSE from Medium-IL UI!).
                // Instead, ZeroState.exe launches the native tray at normal Medium IL on startup if AutoStart is enabled.
                if (FinGuide.IsChecked == true && File.Exists(guideHtml))
                    Installer.LaunchAsUser(guideHtml);
                if (FinLaunch.IsChecked == true && File.Exists(uiExe))
                    Installer.LaunchAsUser(uiExe);
                else if (auto && File.Exists(coreExe))
                    Installer.LaunchAsUser(coreExe, "tray");
            }
            catch (Exception ex)
            {
                Paths.WriteLog("finish: " + ex);
            }
            Close();
        }

        internal void PreviewPage(int page, double progress = 0)
        {
            ShowPage(page);
            if (page == 2)
            {
                StepList.Children.Clear();
                var r1 = AddRow("Install ZeroState & Core Engine");
                var r2 = AddRow("Capture Windows baseline snapshot");
                var r3 = AddRow("Register ZeroStateCore service");
                var r4 = AddRow("Register boot & crash guard");
                var r5 = AddRow("Shortcuts & Apps & features");
                MarkDone(r1, true, "ZeroState.exe · ZeroStateCore.exe · guide");
                MarkDone(r2, true, Paths.BaselinePath);
                MarkActive(r3);
                r3.Detail.Text = "Configuring ETW kernel listener & SCM recovery";
                SetProgress(progress, "Installing core service", "Configuring ETW kernel listener & SCM recovery");
                Elapsed.Text = "elapsed 00:03";
            }
            else if (page == 3)
            {
                SetProgress(1.0);
            }
        }
    }
}
