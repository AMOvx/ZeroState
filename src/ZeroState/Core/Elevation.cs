using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Principal;
using System.Threading.Tasks;

namespace ZeroState.Core
{
    /// <summary>On-demand UAC elevation helper so the dashboard stays non-elevated while privileged ops work in 1 click.</summary>
    public static class Elevation
    {
        public static bool IsAdmin
        {
            get
            {
                using var id = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        public static async Task<int> RunAdminActionAsync(params string[] actions)
        {
            if (IsAdmin) return Execute(actions);

            var argStr = "--admin " + string.Join(" ", actions.Select(Quote));
            var psi = new ProcessStartInfo(Paths.Exe, argStr)
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            try
            {
                using var p = Process.Start(psi);
                if (p == null) return -1;
                await p.WaitForExitAsync();
                return p.ExitCode;
            }
            catch
            {
                return -1;
            }
        }

        public static int Execute(IEnumerable<string> args)
        {
            int rc = 0;
            foreach (var raw in args)
            {
                try
                {
                    if (raw == "start-service")
                    {
                        Installer.StartService();
                    }
                    else if (raw == "restart-service")
                    {
                        Installer.RestartService();
                    }
                    else if (raw == "stop-service")
                    {
                        Installer.StopService();
                    }
                    else if (raw.StartsWith("defender-exclude:", StringComparison.OrdinalIgnoreCase))
                    {
                        var folder = raw["defender-exclude:".Length..];
                        RunHidden("powershell.exe", $"-NoProfile -NonInteractive -Command \"Add-MpPreference -ExclusionPath '{folder.Replace("'", "''")}'\"");
                    }
                    else if (raw == "restore-guard")
                    {
                        var core = Paths.FindCoreExe();
                        if (core != null) RunHidden(core, "guard");
                    }
                    else if (raw == "svchost-consolidate")
                    {
                        SystemScanner.SetSvcHostConsolidationElevated(true);
                    }
                    else if (raw == "svchost-default")
                    {
                        SystemScanner.SetSvcHostConsolidationElevated(false);
                    }
                }
                catch (Exception ex)
                {
                    Paths.WriteLog($"admin action '{raw}' failed: {ex.Message}");
                    rc = 1;
                }
            }
            return rc;
        }

        public static (int Code, string Output) RunHidden(string file, string args, int timeoutMs = 20000)
        {
            try
            {
                var psi = new ProcessStartInfo(file, args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using var p = Process.Start(psi);
                if (p == null) return (-1, "");
                var stdout = p.StandardOutput.ReadToEnd();
                var stderr = p.StandardError.ReadToEnd();
                p.WaitForExit(timeoutMs);
                return (p.ExitCode, (stdout + "\n" + stderr).Trim());
            }
            catch (Exception ex)
            {
                return (-1, ex.Message);
            }
        }

        private static string Quote(string s) => s.Contains(' ') ? $"\"{s}\"" : s;
    }
}
