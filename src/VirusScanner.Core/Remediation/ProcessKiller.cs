using System.ComponentModel;
using System.Diagnostics;

namespace VirusScanner.Core.Remediation;

public enum KillOutcome { Killed, RefusedCritical, NotFound, Failed }

public static class ProcessKiller
{
    /// <summary>Killing any of these blue-screens or logs out Windows (spec S22).</summary>
    public static readonly IReadOnlySet<string> Critical = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "LsaIso", "svchost", "dwm", "fontdrvhost", "MemCompression", "Idle",
    };

    public static KillOutcome Kill(int pid)
    {
        if (pid is 0 or 4 || pid == Environment.ProcessId) return KillOutcome.RefusedCritical;
        Process p;
        try { p = Process.GetProcessById(pid); }
        catch (ArgumentException) { return KillOutcome.NotFound; }
        using (p)
        {
            try
            {
                if (Critical.Contains(p.ProcessName)) return KillOutcome.RefusedCritical;
                p.Kill();
                p.WaitForExit(5000);
                return KillOutcome.Killed;
            }
            catch (InvalidOperationException) { return KillOutcome.NotFound; }
            catch (Win32Exception) { return KillOutcome.Failed; }
        }
    }

    public static IReadOnlyList<int> PidsForImage(string imagePath)
    {
        var res = new List<int>();
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                try
                {
                    if (string.Equals(p.MainModule?.FileName, imagePath, StringComparison.OrdinalIgnoreCase)) res.Add(p.Id);
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException) { }
            }
        return res;
    }
}
