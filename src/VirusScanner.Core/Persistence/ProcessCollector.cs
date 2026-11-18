using System.ComponentModel;
using System.Diagnostics;

namespace VirusScanner.Core.Persistence;

public static class ProcessCollector
{
    /// <summary>Image path and loaded modules of every process we can open (protected processes are skipped).</summary>
    public static IReadOnlyList<string> ImagesAndModules()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                try
                {
                    foreach (ProcessModule m in p.Modules)
                        if (!string.IsNullOrEmpty(m.FileName)) set.Add(m.FileName);
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException or NotSupportedException) { }
            }
        }
        return set.ToList();
    }
}
