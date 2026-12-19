using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VirusScanner.Core.Scanning;

/// <summary>
/// Finds files that are new or changed since a moment, by reading folder listings only (no file is opened).
/// It uses the file system's own ChangeTime, which .NET does not expose: unlike the "modified" date it also moves on a rename,
/// and when a program sets the other dates back. The NTFS change journal is no alternative: by default it holds 32 MB, on a busy PC under an hour.
/// </summary>
public static unsafe class ChangedFiles
{
    const int BufferSize = 64 * 1024, NameOffset = 68; // FILE_FULL_DIR_INFO
    const int FileFullDirectoryInfo = 14;

    /// <summary>Links are not followed and unreadable folders are skipped, like <see cref="ScanTargets.Enumerate"/> does.</summary>
    public static IReadOnlyList<string> Since(DateTimeOffset since, IEnumerable<string> roots, Func<string, bool> wanted, CancellationToken ct)
    {
        var limit = since.ToFileTime();
        var found = new ConcurrentBag<string>();
        var level = roots.ToList();
        while (level.Count > 0)
        {
            var next = new ConcurrentBag<string>();
            Parallel.ForEach(level, new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount, CancellationToken = ct }, dir => Read(dir, limit, wanted, found, next));
            level = [.. next];
        }
        return [.. found];
    }

    static void Read(string dir, long limit, Func<string, bool> wanted, ConcurrentBag<string> found, ConcurrentBag<string> subDirs)
    {
        using var h = CreateFile(@"\\?\" + dir, 1 /* FILE_LIST_DIRECTORY */, FileShare.ReadWrite | FileShare.Delete, 0, FileMode.Open, 0x02000000 /* BACKUP_SEMANTICS */, 0);
        if (h.IsInvalid) return;
        var buf = (byte*)NativeMemory.Alloc(BufferSize);
        try
        {
            while (GetFileInformationByHandleEx(h, FileFullDirectoryInfo, buf, BufferSize))
            {
                for (var e = buf; ; e += *(uint*)e)
                {
                    var attributes = (FileAttributes)(*(uint*)(e + 56));
                    var name = new ReadOnlySpan<char>(e + NameOffset, (int)(*(uint*)(e + 60) / 2));
                    if (name is not ("." or "..") && (attributes & FileAttributes.ReparsePoint) == 0)
                    {
                        if ((attributes & FileAttributes.Directory) != 0) subDirs.Add(Path.Join(dir, name));
                        else
                        {
                            long created = *(long*)(e + 8), written = *(long*)(e + 24), changed = *(long*)(e + 32); // changed is 0 on FAT/exFAT
                            if (Math.Max(changed, Math.Max(created, written)) >= limit && Path.Join(dir, name) is var path && wanted(path)) found.Add(path);
                        }
                    }
                    if (*(uint*)e == 0) break;
                }
            }
        }
        finally { NativeMemory.Free(buf); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string name, uint access, FileShare share, nint security, FileMode mode, uint flags, nint template);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int infoClass, void* buffer, int size);
}
