using System;
using System.IO;
using System.Linq;

namespace ZeroState.Core
{
    public static class Paths
    {
        public static string InstallDir => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ZeroState");

        public static string ProgramDataDir => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ZeroState");

        public static string AppDataDir => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ZeroState");

        public static string Exe => Environment.ProcessPath
            ?? Path.Combine(AppContext.BaseDirectory, "ZeroState.exe");

        public static string ProfilesPath => Path.Combine(ProgramDataDir, "profiles.json");
        public static string DirtyLockPath => Path.Combine(ProgramDataDir, "dirty_state.lock");
        public static string BaselinePath => Path.Combine(ProgramDataDir, "baseline_snapshot.json");
        public static string LogPath => Path.Combine(AppDataDir, "zerostate.log");

        public static string? FindCoreExe()
        {
            var baseDir = Path.GetDirectoryName(Exe) ?? AppContext.BaseDirectory;
            var candidates = new[]
            {
                Path.Combine(baseDir, "ZeroStateCore.exe"),
                Path.Combine(InstallDir, "ZeroStateCore.exe"),
                Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "target", "release", "ZeroStateCore.exe")),
                Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "target", "debug", "ZeroStateCore.exe")),
            };
            return candidates.FirstOrDefault(File.Exists);
        }

        public static string? FindGuideHtml()
        {
            var baseDir = Path.GetDirectoryName(Exe) ?? AppContext.BaseDirectory;
            var candidates = new[]
            {
                Path.Combine(baseDir, "guide", "index.html"),
                Path.Combine(InstallDir, "guide", "index.html"),
                Path.Combine(baseDir, "docs", "guide", "index.html"),
                Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "docs", "guide", "index.html")),
            };
            return candidates.FirstOrDefault(File.Exists);
        }

        public static void WriteLog(string msg)
        {
            try
            {
                Directory.CreateDirectory(AppDataDir);
                File.AppendAllText(LogPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {msg}{Environment.NewLine}");
            }
            catch { }
        }
    }
}
