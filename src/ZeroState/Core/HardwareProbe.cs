using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Win32;

namespace ZeroState.Core
{
    public sealed class MachineIdentity
    {
        public string CpuName { get; set; } = "Windows Processor";
        public string GpuName { get; set; } = "Graphics Adapter";
        public string RamLabel { get; set; } = "";
    }

    /// <summary>Zero-WMI instant registry probe for exact CPU and discrete GPU marketing names.</summary>
    public static class HardwareProbe
    {
        public static MachineIdentity ReadMachineIdentity()
        {
            var id = new MachineIdentity
            {
                CpuName = CleanCpuName(ReadCpuFromRegistry()),
                GpuName = PickBestGpu(ReadGpusFromRegistry()),
                RamLabel = ReadTotalRamLabel()
            };
            return id;
        }

        private static string ReadCpuFromRegistry()
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
                var name = k?.GetValue("ProcessorNameString") as string;
                if (!string.IsNullOrWhiteSpace(name)) return name.Trim();
            }
            catch { }
            return $"{Environment.ProcessorCount}-Thread Processor";
        }

        private static string CleanCpuName(string raw)
        {
            // Trim verbose "(R)", "(TM)", "CPU @ 2.30GHz", "with Radeon Graphics" so the hero title looks razor-clean
            var s = raw
                .Replace("(R)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("(TM)", "", StringComparison.OrdinalIgnoreCase)
                .Replace("11th Gen ", "", StringComparison.OrdinalIgnoreCase)
                .Replace("12th Gen ", "", StringComparison.OrdinalIgnoreCase)
                .Replace("13th Gen ", "", StringComparison.OrdinalIgnoreCase)
                .Replace("14th Gen ", "", StringComparison.OrdinalIgnoreCase);

            int atIdx = s.IndexOf(" @", StringComparison.Ordinal);
            if (atIdx > 6) s = s[..atIdx];
            int withIdx = s.IndexOf(" with ", StringComparison.OrdinalIgnoreCase);
            if (withIdx > 6) s = s[..withIdx];
            s = s.Replace(" CPU", "", StringComparison.OrdinalIgnoreCase);
            while (s.Contains("  ")) s = s.Replace("  ", " ");
            return s.Trim();
        }

        private static List<string> ReadGpusFromRegistry()
        {
            var list = new List<string>();
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
                if (root == null) return list;

                foreach (var subName in root.GetSubKeyNames())
                {
                    if (!subName.All(char.IsDigit)) continue;
                    try
                    {
                        using var sub = root.OpenSubKey(subName);
                        var desc = sub?.GetValue("DriverDesc") as string
                                   ?? sub?.GetValue("HardwareInformation.AdapterString") as string;
                        if (!string.IsNullOrWhiteSpace(desc) &&
                            !desc.Contains("Basic Display", StringComparison.OrdinalIgnoreCase) &&
                            !desc.Contains("Virtual", StringComparison.OrdinalIgnoreCase))
                        {
                            list.Add(desc.Trim());
                        }
                    }
                    catch { }
                }
            }
            catch { }
            return list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static string PickBestGpu(List<string> gpus)
        {
            if (gpus.Count == 0) return "DirectX Graphics Adapter";
            // Prefer discrete NVIDIA/AMD/Arc GPU first on Optimus laptops
            var discrete = gpus.FirstOrDefault(g =>
                g.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) ||
                g.Contains("GeForce", StringComparison.OrdinalIgnoreCase) ||
                g.Contains("Radeon RX", StringComparison.OrdinalIgnoreCase) ||
                g.Contains("Arc ", StringComparison.OrdinalIgnoreCase));
            return discrete ?? gpus[0];
        }

        private static string ReadTotalRamLabel()
        {
            try
            {
                var info = GC.GetGCMemoryInfo();
                double gb = info.TotalAvailableMemoryBytes / (1024.0 * 1024.0 * 1024.0);
                if (gb >= 1) return $"{Math.Round(gb)} GB RAM";
            }
            catch { }
            return "";
        }
    }
}
