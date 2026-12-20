using System;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Windows;
using ZeroState.Core;
using ZeroState.UI;

namespace ZeroState
{
    public partial class App : Application
    {
        private Mutex? _single;
        private EventWaitHandle? _showSignal;
        private EventWaitHandle? _exitSignal;
        public static MainWindow? Shell { get; private set; }

        protected override void OnStartup(StartupEventArgs e)
        {
            var args = e.Args;
            DispatcherUnhandledException += (_, ex) =>
            {
                Paths.WriteLog("UI error: " + ex.Exception);
                ex.Handled = true;
            };

            if (args.Length > 1 && args[0] == "--snapshot")
            {
                Snapshot.Run(args[1]);
                return;
            }

            // 1. Elevated on-demand admin helper (start/restart service, Defender exclusion, guard)
            if (args.Length > 0 && args[0] == "--admin")
            {
                Shutdown(Elevation.Execute(args.Skip(1)));
                return;
            }

            bool silentInstall = args.Any(a =>
                a.Equals("--install-silent", StringComparison.OrdinalIgnoreCase)
                || a.Equals("/silent", StringComparison.OrdinalIgnoreCase)
                || a.Equals("/S", StringComparison.OrdinalIgnoreCase));
            bool silentUninstall = args.Any(a =>
                a.Equals("--uninstall-silent", StringComparison.OrdinalIgnoreCase));
            bool setup = !silentInstall && Installer.IsSetupMode(args);
            bool uninstall = !silentUninstall && args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase);

            // 2. Setup, Uninstall, and Silent WinGet Install/Uninstall require elevation
            if ((setup || uninstall || silentInstall || silentUninstall) && !Elevation.IsAdmin)
            {
                try
                {
                    var p = Process.Start(new ProcessStartInfo(Paths.Exe, string.Join(" ", args))
                    {
                        UseShellExecute = true,
                        Verb = "runas"
                    });
                    if (silentInstall || silentUninstall)
                    {
                        p?.WaitForExit();
                        Shutdown(p?.ExitCode ?? 1);
                        return;
                    }
                }
                catch
                {
                    if (silentInstall || silentUninstall) { Shutdown(1); return; }
                }
                Shutdown();
                return;
            }

            if (silentInstall)
            {
                Shutdown(Installer.RunSilentInstall(Paths.InstallDir));
                return;
            }

            if (silentUninstall)
            {
                Installer.UninstallAsync(keepProfiles: false).GetAwaiter().GetResult();
                Shutdown(0);
                return;
            }

            if (setup)
            {
                var w = new SetupWindow();
                w.Closed += (_, _) => Shutdown();
                w.Show();
                return;
            }

            if (uninstall)
            {
                var w = new UninstallWindow();
                w.Closed += (_, _) => Shutdown();
                w.Show();
                return;
            }

            // 3. Normal dashboard mode: single instance; second click brings existing window forward
            _single = new Mutex(true, "ZeroState.Dashboard.SingleInstance", out bool first);
            _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, "ZeroState.Dashboard.Show");
            _exitSignal = new EventWaitHandle(false, EventResetMode.AutoReset, "ZeroState.Dashboard.Exit");
            if (!first)
            {
                _showSignal.Set();
                Shutdown();
                return;
            }

            new Thread(() =>
            {
                while (_showSignal.WaitOne())
                    Dispatcher.Invoke(ShowMain);
            })
            { IsBackground = true }.Start();

            // Allows Tray "Exit Completely (0% Resources)" to shut down Dashboard UI cleanly BEFORE stopping the service!
            new Thread(() =>
            {
                if (_exitSignal.WaitOne())
                {
                    try { Dispatcher.Invoke(() => Shell?.ShutdownUiOnlyImmediate()); } catch { }
                    Environment.Exit(0);
                }
            })
            { IsBackground = true }.Start();

            Shell = new MainWindow();
            Shell.Closed += (_, _) => Shutdown();
            ShowMain();
        }

        private void ShowMain()
        {
            Shell ??= new MainWindow();
            Shell.Show();
            if (Shell.WindowState == WindowState.Minimized)
                Shell.WindowState = WindowState.Normal;
            Shell.Activate();
        }
    }
}
