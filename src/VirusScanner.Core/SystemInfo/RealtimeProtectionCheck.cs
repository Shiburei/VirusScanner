using System.Management;
using System.ServiceProcess;

namespace VirusScanner.Core.SystemInfo;

public static class RealtimeProtectionCheck
{
    /// <summary>SecurityCenter2 productState: bits 12-15 = 1 means real-time protection on.</summary>
    public static bool IsRealtimeOn(int productState) => ((productState >> 12) & 0xF) == 1;

    public static (bool Active, string Detail) Get()
    {
        var products = new List<(string Name, int State)>();
        try
        {
            using var s = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct");
            foreach (ManagementObject o in s.Get())
                products.Add((o["displayName"] as string ?? "?", Convert.ToInt32(o["productState"])));
        }
        catch (ManagementException) { }
        return Evaluate(products, DefenderServiceRunning());
    }

    public static (bool Active, string Detail) Evaluate(IReadOnlyList<(string Name, int State)> products, bool defenderServiceRunning)
    {
        if (products.Count == 0) return (false, "Kayıtlı antivirüs ürünü yok");
        var notes = new List<string>();
        bool active = false;
        foreach (var (name, state) in products)
        {
            var isDefender = name.Contains("Defender", StringComparison.OrdinalIgnoreCase);
            var on = IsRealtimeOn(state) && (!isDefender || defenderServiceRunning);
            active |= on;
            notes.Add(isDefender && !defenderServiceRunning
                ? $"{name} kayıtlı ama servisi yok/çalışmıyor"
                : $"{name}: gerçek zamanlı koruma {(on ? "açık" : "kapalı")}");
        }
        return (active, string.Join("; ", notes));
    }

    static bool DefenderServiceRunning()
    {
        try
        {
            using var sc = new ServiceController("WinDefend");
            return sc.Status == ServiceControllerStatus.Running;
        }
        catch (InvalidOperationException) { return false; }
    }
}
