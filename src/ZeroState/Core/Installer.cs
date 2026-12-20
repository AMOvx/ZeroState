using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace ZeroState.Core
{
    /// <summary>
    /// Self-installing engine modeled on single-file simplicity:
    /// ZeroStateSetup.exe and ZeroState.exe are the exact same binary, with ZeroStateCore.exe
    /// (native Rust Service + Boot Guard + Tray Shield) and the offline browser guide embedded inside.
    /// </summary>
    public static class Installer
    {
        public const string ServiceName = "ZeroStateCore";
        private const string LegacyServiceName = "ZeroStateDaemon";
        public const string BootTaskName = "ZeroStateBootGuard";
        private const string ArpKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\ZeroState";
        private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValue = "ZeroState";
        private const string PrefsKey = @"Software\ZeroState";
        private const string ZeroResourceCloseValue = "ZeroResourceClose";
        // Grants Interactive User (IU) strictly Start/Stop/Query (RP/WP) — NEVER ChangeConfig (DC) or Delete (SD) —
        // so waking ZeroStateCore after a 0%-Resource Exit works smoothly without UAC!
        private const string ServiceUserControlSddl =
            "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern IntPtr FindWindowW(string? lpClassName, string? lpWindowName);

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        private const uint WmClose = 0x0010;

        public static string Version => Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "2.1.0";
        public static string StartMenuLink => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "ZeroState.lnk");
        public static string DesktopLink => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ZeroState.lnk");

        public static bool IsSetupMode(string[] args) =>
            args.Contains("--setup", StringComparer.OrdinalIgnoreCase)
            || Path.GetFileNameWithoutExtension(Paths.Exe).Contains("setup", StringComparison.OrdinalIgnoreCase);

        public static bool IsAutoStartEnabled()
        {
            try
            {
                using var k = Registry.CurrentUser.OpenSubKey(RunKey);
                return !string.IsNullOrWhiteSpace(k?.GetValue(RunValue) as string);
            }
            catch { return false; }
        }

        public static void SetAutoStart(bool enabled, string? coreExePath = null)
        {
            try
            {
                using var k = Registry.CurrentUser.CreateSubKey(RunKey);
                if (enabled)
                {
                    var core = coreExePath ?? Paths.FindCoreExe() ?? Path.Combine(Paths.InstallDir, "ZeroStateCore.exe");
                    k.SetValue(RunValue, $"\"{core}\" tray");
                }
                else
                {
                    k.DeleteValue(RunValue, false);
                }
            }
            catch (Exception ex) { Paths.WriteLog("SetAutoStart: " + ex.Message); }
        }

        public static bool IsZeroResourceCloseEnabled()
        {
            try
            {
                using var k = Registry.CurrentUser.OpenSubKey(PrefsKey);
                var val = k?.GetValue(ZeroResourceCloseValue);
                return val is int i && i == 1;
            }
            catch { return false; }
        }

        public static void SetZeroResourceClose(bool enabled)
        {
            try
            {
                using var k = Registry.CurrentUser.CreateSubKey(PrefsKey);
                k.SetValue(ZeroResourceCloseValue, enabled ? 1 : 0, RegistryValueKind.DWord);
            }
            catch (Exception ex) { Paths.WriteLog("SetZeroResourceClose: " + ex.Message); }
        }

        /// <summary>
        /// Cleanly signals the native Win32 Tray window to destroy itself (calling NIM_DELETE so no ghost icon lingers),
        /// then waits briefly for the tray process to exit to 0.0 MB RAM.
        /// </summary>
        public static void StopTrayShieldGracefully()
        {
            try
            {
                IntPtr hwnd = FindWindowW("ZeroStateCoreTrayWindow", null);
                if (hwnd != IntPtr.Zero)
                {
                    PostMessageW(hwnd, WmClose, IntPtr.Zero, IntPtr.Zero);
                    System.Threading.Thread.Sleep(180);
                }
            }
            catch { }
        }

        /// <summary>
        /// Attempts to start the ZeroStateCore service without UAC (authorized via our IU RP/WP SDDL).
        /// </summary>
        public static bool TryStartServiceDirect()
        {
            var (code, _) = Elevation.RunHidden("sc.exe", $"start {ServiceName}", 8000);
            return code == 0;
        }

        public static void StopRunningInstances()
        {
            StopService();
            // Stop legacy service if upgrading from an older layout
            Elevation.RunHidden("sc.exe", $"stop {LegacyServiceName}", 5000);
            Elevation.RunHidden("sc.exe", $"delete {LegacyServiceName}", 5000);

            foreach (var name in new[] { "ZeroStateCore", "ZeroStateDaemon", "ZeroStateTray", "ZeroStateUI" })
            {
                foreach (var p in Process.GetProcessesByName(name))
                    try { p.Kill(); p.WaitForExit(2500); } catch { }
            }
            foreach (var p in Process.GetProcessesByName("ZeroState").Where(p => p.Id != Environment.ProcessId))
                try { p.Kill(); p.WaitForExit(2500); } catch { }
        }

        public static void CopyAppAndAssets(string dir)
        {
            Directory.CreateDirectory(dir);
            Directory.CreateDirectory(Paths.ProgramDataDir);
            Directory.CreateDirectory(Path.Combine(dir, "guide"));

            StopRunningInstances();

            // 1. Copy self as ZeroState.exe
            var uiTarget = Path.Combine(dir, "ZeroState.exe");
            if (!string.Equals(Path.GetFullPath(Paths.Exe), Path.GetFullPath(uiTarget), StringComparison.OrdinalIgnoreCase))
                File.Copy(Paths.Exe, uiTarget, true);

            var asm = Assembly.GetExecutingAssembly();

            // 2. Extract embedded ZeroStateCore.exe (or copy sibling in dev builds)
            var coreTarget = Path.Combine(dir, "ZeroStateCore.exe");
            using (var coreStream = asm.GetManifestResourceStream("ZeroStateCore.exe"))
            {
                if (coreStream != null)
                {
                    using var dst = File.Create(coreTarget);
                    coreStream.CopyTo(dst);
                }
                else
                {
                    var existingCore = Paths.FindCoreExe();
                    if (existingCore != null && !string.Equals(Path.GetFullPath(existingCore), Path.GetFullPath(coreTarget), StringComparison.OrdinalIgnoreCase))
                        File.Copy(existingCore, coreTarget, true);
                }
            }

            // 3. Extract embedded offline guide booklet
            var guideTarget = Path.Combine(dir, "guide", "index.html");
            using (var guideStream = asm.GetManifestResourceStream("guide/index.html"))
            {
                if (guideStream != null)
                {
                    using var dst = File.Create(guideTarget);
                    guideStream.CopyTo(dst);
                }
            }

            // 4. Extract custom icon (used by ZeroStateCore tray & shortcuts)
            var icoTarget = Path.Combine(dir, "zerostate.ico");
            using (var icoStream = asm.GetManifestResourceStream("zerostate.ico"))
            {
                if (icoStream != null)
                {
                    using var dst = File.Create(icoTarget);
                    icoStream.CopyTo(dst);
                }
            }
        }

        public static void CaptureBaseline(string dir)
        {
            var core = Path.Combine(dir, "ZeroStateCore.exe");
            if (File.Exists(core))
                Elevation.RunHidden(core, "guard --capture-baseline", 15000);
        }

        public static (bool Ok, string Detail) InstallAndStartService(string dir)
        {
            var core = Path.Combine(dir, "ZeroStateCore.exe");
            if (!File.Exists(core)) return (false, "ZeroStateCore.exe not found");

            Elevation.RunHidden("sc.exe", $"stop {ServiceName}", 5000);
            Elevation.RunHidden("sc.exe", $"delete {ServiceName}", 5000);

            var (c1, o1) = Elevation.RunHidden("sc.exe",
                $"create {ServiceName} binPath= \"\\\"{core}\\\" --service\" start= auto DisplayName= \"ZeroState Isolation Core\"");
            if (c1 != 0) return (false, "sc create failed: " + o1);

            Elevation.RunHidden("sc.exe",
                $"description {ServiceName} \"ZeroState v2.0 anti-cheat-safe Windows resource isolator (ETW + 7-Phase Deep Game Genome Analyzer + ACID Rollback).\"");
            Elevation.RunHidden("sc.exe",
                $"failure {ServiceName} reset= 86400 actions= restart/1000/restart/2000/run/5000 command= \"\\\"{core}\\\" guard\"");
            // Allow logged-in Interactive User to Start/Stop ZeroStateCore cleanly after True Zero-Resource Exit (no DC/SD rights).
            Elevation.RunHidden("sc.exe", $"sdset {ServiceName} \"{ServiceUserControlSddl}\"", 6000);

            var (c2, _) = Elevation.RunHidden("sc.exe", $"start {ServiceName}", 12000);
            return c2 == 0
                ? (true, "NT AUTHORITY\\SYSTEM · auto-start · SCM guard active")
                : (true, "installed (auto-start on next boot)");
        }

        public static bool InstallBootGuardTask(string dir)
        {
            var core = Path.Combine(dir, "ZeroStateCore.exe");
            if (!File.Exists(core)) return false;

            Elevation.RunHidden("schtasks.exe", $"/Delete /TN {BootTaskName} /F", 5000);
            var (code, _) = Elevation.RunHidden("schtasks.exe",
                $"/Create /TN {BootTaskName} /TR \"\\\"{core}\\\" guard\" /SC ONSTART /RU SYSTEM /RL HIGHEST /F");
            return code == 0;
        }

        public static void StartService() => Elevation.RunHidden("sc.exe", $"start {ServiceName}", 12000);
        public static void StopService() => Elevation.RunHidden("sc.exe", $"stop {ServiceName}", 8000);
        public static void RestartService()
        {
            StopService();
            System.Threading.Thread.Sleep(450);
            StartService();
        }

        public static void CreateShortcut(string link, string target, string args = "")
        {
            var t = Type.GetTypeFromProgID("WScript.Shell");
            if (t == null) return;
            dynamic sh = Activator.CreateInstance(t)!;
            dynamic s = sh.CreateShortcut(link);
            s.TargetPath = target;
            s.Arguments = args;
            s.WorkingDirectory = Path.GetDirectoryName(target);
            s.IconLocation = target + ",0";
            s.Description = "ZeroState — Deterministic Windows Resource Isolator";
            s.Save();
        }

        public static void RegisterAppsAndFeatures(string dir)
        {
            var exe = Path.Combine(dir, "ZeroState.exe");
            var core = Path.Combine(dir, "ZeroStateCore.exe");
            long bytes = (File.Exists(exe) ? new FileInfo(exe).Length : 0)
                       + (File.Exists(core) ? new FileInfo(core).Length : 0);

            using var k = Registry.LocalMachine.CreateSubKey(ArpKey);
            k.SetValue("DisplayName", "ZeroState");
            k.SetValue("DisplayVersion", Version);
            k.SetValue("Publisher", "AMO");
            k.SetValue("DisplayIcon", exe + ",0");
            k.SetValue("InstallLocation", dir);
            k.SetValue("UninstallString", $"\"{exe}\" --uninstall");
            k.SetValue("QuietUninstallString", $"\"{exe}\" --uninstall-silent");
            k.SetValue("NoModify", 1, RegistryValueKind.DWord);
            k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            k.SetValue("EstimatedSize", (int)(bytes / 1024), RegistryValueKind.DWord);
        }

        /// <summary>Starts a program or HTML guide as the normal desktop user, even from an elevated installer.</summary>
        public static void LaunchAsUser(string path, string args = "")
        {
            if (Elevation.IsAdmin && string.IsNullOrEmpty(args))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = false });
            }
            else
            {
                Process.Start(new ProcessStartInfo(path, args) { UseShellExecute = true });
            }
        }

        public static void StartTrayShield(string dir)
        {
            var core = Path.Combine(dir, "ZeroStateCore.exe");
            if (!File.Exists(core)) return;
            try
            {
                Process.Start(new ProcessStartInfo(core, "tray")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = dir
                });
            }
            catch { }
        }

        /// <summary>Unattended silent installation entry point for WinGet (`winget install AMOvx.ZeroState`).</summary>
        public static int RunSilentInstall(string dir)
        {
            try
            {
                CopyAppAndAssets(dir);
                CaptureBaseline(dir);
                InstallAndStartService(dir);
                InstallBootGuardTask(dir);
                var exe = Path.Combine(dir, "ZeroState.exe");
                var core = Path.Combine(dir, "ZeroStateCore.exe");
                CreateShortcut(StartMenuLink, exe);
                CreateShortcut(DesktopLink, exe);
                RegisterAppsAndFeatures(dir);
                SetAutoStart(true, core);
                return 0;
            }
            catch (Exception ex)
            {
                Paths.WriteLog("silent install failed: " + ex);
                return 1;
            }
        }

        public static async Task UninstallAsync(bool keepProfiles)
        {
            await Task.Run(() =>
            {
                var dir = Path.GetDirectoryName(Paths.Exe) ?? Paths.InstallDir;
                var core = Path.Combine(dir, "ZeroStateCore.exe");

                // 1. Force full baseline restoration BEFORE tearing down anything
                if (File.Exists(core))
                    Elevation.RunHidden(core, "guard --force-baseline", 15000);

                // 2. Stop & delete service, legacy service, boot task, tray, auto-start
                SetAutoStart(false);
                StopRunningInstances();
                Elevation.RunHidden("sc.exe", $"delete {ServiceName}", 6000);
                Elevation.RunHidden("schtasks.exe", $"/Delete /TN {BootTaskName} /F", 6000);

                // 3. Remove shortcuts and Apps & Features entry
                foreach (var link in new[] { StartMenuLink, DesktopLink })
                    try { File.Delete(link); } catch { }
                try { Registry.LocalMachine.DeleteSubKeyTree(ArpKey, false); } catch { }

                // 4. Optional ProgramData cleanup
                if (!keepProfiles)
                    try { if (Directory.Exists(Paths.ProgramDataDir)) Directory.Delete(Paths.ProgramDataDir, true); } catch { }

                // 5. Schedule post-exit deletion of install directory
                Process.Start(new ProcessStartInfo("cmd.exe",
                    $"/c for /l %i in (1,1,45) do (timeout /t 1 /nobreak >nul & rmdir /s /q \"{dir}\" 2>nul & if not exist \"{dir}\" exit)")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
            });
        }
    }
}
