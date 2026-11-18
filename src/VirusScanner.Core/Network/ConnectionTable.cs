using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace VirusScanner.Core.Network;

public sealed record TcpConnection(IPEndPoint Local, IPEndPoint Remote, string State, int Pid, string? ProcessPath);

public static class ConnectionTable
{
    static readonly string[] States = ["?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"];

    public static IReadOnlyList<TcpConnection> Get()
    {
        var res = new List<TcpConnection>();
        var paths = new Dictionary<int, string?>();
        string? PathOf(int pid)
        {
            if (paths.TryGetValue(pid, out var p)) return p;
            try { using var proc = Process.GetProcessById(pid); p = proc.MainModule?.FileName; }
            catch (Exception e) when (e is ArgumentException or Win32Exception or InvalidOperationException) { p = null; }
            return paths[pid] = p;
        }

        foreach (var (state, local, remote, pid) in Read(AF_INET).Concat(Read(AF_INET6)))
            res.Add(new(local, remote, state < States.Length ? States[state] : state.ToString(), pid, pid > 4 ? PathOf(pid) : null));
        return res;
    }

    const int AF_INET = 2, AF_INET6 = 23, TCP_TABLE_OWNER_PID_ALL = 5;

    static int Port(uint p) => (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));

    static IEnumerable<(int State, IPEndPoint Local, IPEndPoint Remote, int Pid)> Read(int af)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
        var buf = Marshal.AllocHGlobal(size);
        var rows = new List<(int, IPEndPoint, IPEndPoint, int)>();
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return rows;
            int n = Marshal.ReadInt32(buf);
            var row = buf + 4;
            for (int i = 0; i < n; i++)
            {
                if (af == AF_INET)
                {
                    // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (6 × DWORD)
                    int state = Marshal.ReadInt32(row);
                    var la = new IPAddress((uint)Marshal.ReadInt32(row, 4));
                    var lp = Port((uint)Marshal.ReadInt32(row, 8));
                    var ra = new IPAddress((uint)Marshal.ReadInt32(row, 12));
                    var rp = Port((uint)Marshal.ReadInt32(row, 16));
                    int pid = Marshal.ReadInt32(row, 20);
                    rows.Add((state, new(la, lp), new(ra, rp), pid));
                    row += 24;
                }
                else
                {
                    // MIB_TCP6ROW_OWNER_PID: localAddr[16], scope, port, remoteAddr[16], scope, port, state, pid
                    var lab = new byte[16]; Marshal.Copy(row, lab, 0, 16);
                    var lp = Port((uint)Marshal.ReadInt32(row, 20));
                    var rab = new byte[16]; Marshal.Copy(row + 24, rab, 0, 16);
                    var rp = Port((uint)Marshal.ReadInt32(row, 44));
                    int state = Marshal.ReadInt32(row, 48);
                    int pid = Marshal.ReadInt32(row, 52);
                    rows.Add((state, new(new IPAddress(lab), lp), new(new IPAddress(rab), rp), pid));
                    row += 56;
                }
            }
            return rows;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);
}
