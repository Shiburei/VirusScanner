using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace VirusScanner.Core.Analysis;

/// <summary>Authenticode check: embedded signature first, then the Windows catalog (most system files are catalog-signed).</summary>
public static class SignatureChecker
{
    const uint TRUST_E_NOSIGNATURE = 0x800B0100, TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003, TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;
    const uint CERT_E_REVOKED = 0x800B010C, CERT_E_REVOCATION_FAILURE = 0x800B010E, CRYPT_E_REVOCATION_OFFLINE = 0x80092013, CRYPT_E_NO_REVOCATION_CHECK = 0x80092012;

    /// <param name="onlineRevocation">false for bulk checks: skips CRL/OCSP network round-trips (a revoked cert is then only caught if cached).</param>
    public static SignatureInfo Check(string path, bool onlineRevocation = true)
    {
        try
        {
            var r = VerifyEmbedded(path, revocation: onlineRevocation);
            if (IsRevocationUnknown(r)) r = VerifyEmbedded(path, revocation: false); // offline: still trust the chain
            if (r == 0) return new(SignatureStatus.Valid, SignerOf(path), ThumbprintOf(path), false);
            if (r == CERT_E_REVOKED) return new(SignatureStatus.Revoked, SignerOf(path), ThumbprintOf(path), false);
            if (r is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
                return CheckCatalog(path, onlineRevocation) ?? new(SignatureStatus.Unsigned, null, null, false);
            return new(SignatureStatus.Invalid, SignerOf(path), ThumbprintOf(path), false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new(SignatureStatus.Unsigned, null, null, false);
        }
    }

    static bool IsRevocationUnknown(uint r) => r is CERT_E_REVOCATION_FAILURE or CRYPT_E_REVOCATION_OFFLINE or CRYPT_E_NO_REVOCATION_CHECK;

    static string? SignerOf(string signedFile)
    {
        try
        {
#pragma warning disable SYSLIB0057
            var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFile));
#pragma warning restore SYSLIB0057
            return c.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (Exception) { return null; }
    }

    static string? ThumbprintOf(string signedFile)
    {
        try { return X509Certificate.CreateFromSignedFile(signedFile).GetCertHashString(); } catch (Exception) { return null; }
    }

    static uint VerifyEmbedded(string path, bool revocation)
    {
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            return Verify(WTD_CHOICE_FILE, pFile, revocation);
        }
        finally { Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile); Marshal.FreeHGlobal(pFile); }
    }

    static SignatureInfo? CheckCatalog(string path, bool onlineRevocation)
    {
        if (!CryptCATAdminAcquireContext2(out var hAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0)) return null;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            uint size = 0;
            CryptCATAdminCalcHashFromFileHandle2(hAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref size, null, 0);
            if (size == 0) return null;
            var hash = new byte[size];
            if (!CryptCATAdminCalcHashFromFileHandle2(hAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref size, hash, 0)) return null;

            var hCat = CryptCATAdminEnumCatalogFromHash(hAdmin, hash, size, 0, IntPtr.Zero);
            if (hCat == IntPtr.Zero) return null;
            try
            {
                var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(hCat, ref ci, 0)) return null;
                var tag = Convert.ToHexString(hash);
                var hashPin = GCHandle.Alloc(hash, GCHandleType.Pinned);
                try
                {
                    var cat = new WINTRUST_CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                        pcwszCatalogFilePath = ci.wszCatalogFile,
                        pcwszMemberTag = tag,
                        pcwszMemberFilePath = path,
                        pbCalculatedFileHash = hashPin.AddrOfPinnedObject(),
                        cbCalculatedFileHash = size,
                        hCatAdmin = hAdmin,
                    };
                    var pCat = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                    try
                    {
                        Marshal.StructureToPtr(cat, pCat, false);
                        var r = Verify(WTD_CHOICE_CATALOG, pCat, revocation: onlineRevocation);
                        if (IsRevocationUnknown(r)) r = Verify(WTD_CHOICE_CATALOG, pCat, revocation: false);
                        var signer = SignerOf(ci.wszCatalogFile);
                        var thumb = ThumbprintOf(ci.wszCatalogFile);
                        return r switch
                        {
                            0 => new(SignatureStatus.Valid, signer, thumb, true),
                            CERT_E_REVOKED => new(SignatureStatus.Revoked, signer, thumb, true),
                            _ => new(SignatureStatus.Invalid, signer, thumb, true),
                        };
                    }
                    finally { Marshal.DestroyStructure<WINTRUST_CATALOG_INFO>(pCat); Marshal.FreeHGlobal(pCat); }
                }
                finally { hashPin.Free(); }
            }
            finally { CryptCATAdminReleaseCatalogContext(hAdmin, hCat, 0); }
        }
        finally { CryptCATAdminReleaseContext(hAdmin, 0); }
    }

    static uint Verify(uint unionChoice, IntPtr pInfo, bool revocation)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = revocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE,
            dwUnionChoice = unionChoice,
            pInfo = pInfo,
            dwStateAction = WTD_STATEACTION_VERIFY,
            dwProvFlags = revocation ? WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT : 0,
        };
        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        var r = (uint)WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        return r;
    }

    // --- interop ---
    static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0, WTD_REVOKE_WHOLECHAIN = 1, WTD_CHOICE_FILE = 1, WTD_CHOICE_CATALOG = 2;
    const uint WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x80;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pInfo;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}
