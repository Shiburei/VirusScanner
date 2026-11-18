using System.Runtime.InteropServices;
using System.Text;

namespace VirusScanner.Core.Network;

public sealed record WifiInfo(string Ssid, string Auth, string Cipher);

public static class WifiSecurity
{
    public static NetworkFinding? Assess(WifiInfo w)
    {
        if (w.Auth is "Open" || w.Auth == "WEP" || w.Cipher.StartsWith("WEP"))
            return new("Wi-Fi", FindingSeverity.Danger, w.Auth == "Open" && !w.Cipher.StartsWith("WEP") ? "Şifresiz (açık) Wi-Fi ağı" : "WEP şifreleme (kırılabilir)",
                $"{w.Ssid}: trafiğin aynı ağdaki herkes tarafından görülebilir");
        if (w.Auth.StartsWith("WPA-")) return new("Wi-Fi", FindingSeverity.Warning, "Eski WPA (v1) şifreleme", $"{w.Ssid}: router'da WPA2/WPA3 seç");
        if (w.Cipher == "TKIP") return new("Wi-Fi", FindingSeverity.Warning, "TKIP şifreleme (eski)", $"{w.Ssid}: router'da AES/CCMP seç");
        return null;
    }

    static readonly Dictionary<int, string> Auths = new()
    {
        [1] = "Open", [2] = "WEP", [3] = "WPA-Enterprise", [4] = "WPA-PSK", [5] = "WPA-None", [6] = "WPA2-Enterprise", [7] = "WPA2-PSK",
        [8] = "WPA3-Enterprise-192", [9] = "WPA3-SAE", [10] = "OWE", [11] = "WPA3-Enterprise",
    };
    static readonly Dictionary<int, string> Ciphers = new()
    {
        [0] = "Yok", [1] = "WEP40", [2] = "TKIP", [4] = "CCMP", [5] = "WEP104", [8] = "GCMP", [9] = "GCMP-256", [0x101] = "WEP",
    };

    /// <summary>Current Wi-Fi connection via the Native Wifi API, or null when not on Wi-Fi.</summary>
    public static WifiInfo? Current()
    {
        if (WlanOpenHandle(2, IntPtr.Zero, out _, out var h) != 0) return null;
        try
        {
            if (WlanEnumInterfaces(h, IntPtr.Zero, out var list) != 0) return null;
            try
            {
                int n = Marshal.ReadInt32(list);
                for (int i = 0; i < n; i++)
                {
                    var info = list + 8 + i * 532; // WLAN_INTERFACE_INFO: GUID(16) + WCHAR[256] + state(4)
                    var guid = Marshal.PtrToStructure<Guid>(info);
                    if (WlanQueryInterface(h, ref guid, 7 /* current_connection */, IntPtr.Zero, out _, out var data, out _) != 0) continue;
                    try
                    {
                        // WLAN_CONNECTION_ATTRIBUTES: state, mode, profile[256 WCHAR] = 520; association (68) at 520; security at 588
                        int ssidLen = Marshal.ReadInt32(data, 520);
                        var ssid = new byte[Math.Clamp(ssidLen, 0, 32)];
                        Marshal.Copy(data + 524, ssid, 0, ssid.Length);
                        int auth = Marshal.ReadInt32(data, 596), cipher = Marshal.ReadInt32(data, 600);
                        return new WifiInfo(Encoding.UTF8.GetString(ssid), Auths.GetValueOrDefault(auth, $"#{auth}"), Ciphers.GetValueOrDefault(cipher, $"#{cipher}"));
                    }
                    finally { WlanFreeMemory(data); }
                }
                return null;
            }
            finally { WlanFreeMemory(list); }
        }
        finally { WlanCloseHandle(h, IntPtr.Zero); }
    }

    [DllImport("wlanapi.dll")] static extern int WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiated, out IntPtr handle);
    [DllImport("wlanapi.dll")] static extern int WlanCloseHandle(IntPtr handle, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern int WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")] static extern int WlanQueryInterface(IntPtr handle, ref Guid iface, int opCode, IntPtr reserved, out int dataSize, out IntPtr data, out int opcodeValueType);
    [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr mem);
}
