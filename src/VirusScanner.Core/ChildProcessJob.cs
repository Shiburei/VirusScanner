using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace VirusScanner.Core;

/// <summary>
/// One Job object with KILL_ON_JOB_CLOSE: when VirusScanner exits (even if killed), Windows ends clamd and the
/// external scanners we started, so nothing keeps running in the background (spec S7).
/// It also holds them and their children (MSRT works in MRT.exe) at Idle priority: at normal priority they fill the
/// efficiency cores and sound crackles. On an idle PC they still get every core.
/// </summary>
public static class ChildProcessJob
{
    static readonly Lazy<IntPtr> Job = new(Create);

    static IntPtr Create()
    {
        var h = CreateJobObject(IntPtr.Zero, null);
        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PRIORITY_CLASS;
        info.BasicLimitInformation.PriorityClass = IDLE_PRIORITY_CLASS;
        var size = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        var ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            if (!SetInformationJobObject(h, 9 /* ExtendedLimitInformation */, ptr, (uint)size)) throw new Win32Exception();
        }
        finally { Marshal.FreeHGlobal(ptr); }
        return h; // intentionally never closed: the handle closing at process exit is what kills the children
    }

    /// <summary>Returns false if the process already exited or could not be added.</summary>
    public static bool Add(Process p)
    {
        try { return AssignProcessToJobObject(Job.Value, p.Handle); }
        catch (InvalidOperationException) { return false; }
        catch (Win32Exception) { p.Kill(); throw; } // without its limits the job would not end the scanner with the app
    }

    internal static bool Contains(Process p) => IsProcessInJob(p.Handle, Job.Value, out var r) && r;

    const uint JOB_OBJECT_LIMIT_PRIORITY_CLASS = 0x20, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
    const uint IDLE_PRIORITY_CLASS = 0x40;

    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IO_COUNTERS { public ulong a, b, c, d, e, f; }

    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attrs, string? name);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint length);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")] static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);
}
