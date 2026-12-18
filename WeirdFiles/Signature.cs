using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace WeirdFiles;

public enum SigState { Unknown, Valid, Unsigned, Invalid, Untrusted, Expired, NotApplicable, Error }

public sealed class SignatureInfo
{
    public SigState State { get; set; }
    public string Signer { get; set; } = "";
    public bool Catalog { get; set; }
    public string Message { get; set; } = "";
    /// <summary>The certificate chain ends in a Microsoft root certificate.</summary>
    public bool MicrosoftRoot { get; set; }

    public string Short => State switch
    {
        SigState.Valid => Catalog ? "Valid (catalog)" : "Valid",
        SigState.Unsigned => "Unsigned",
        SigState.Invalid => "INVALID",
        SigState.Untrusted => "Untrusted",
        SigState.Expired => "Expired",
        SigState.NotApplicable => "Not signable",
        SigState.Error => "Error",
        _ => "?"
    };
}

/// <summary>Verifies Authenticode signatures, both embedded and via Windows security catalogs.</summary>
public static class Signature
{
    static readonly ConcurrentDictionary<string, SignatureInfo> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static SignatureInfo Check(string path)
    {
        if (string.IsNullOrEmpty(path) || !File.Exists(path))
            return new SignatureInfo { State = SigState.Error, Message = "File does not exist" };
        string key;
        try { key = path + "|" + File.GetLastWriteTimeUtc(path).Ticks; } catch { key = path; }
        return Cache.GetOrAdd(key, _ => CheckUncached(path));
    }

    const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
    const int CERT_E_EXPIRED = unchecked((int)0x800B0101);
    const int CERT_E_REVOKED = unchecked((int)0x800B010C);
    const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
    const int CERT_E_CHAINING = unchecked((int)0x800B010A);
    const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);
    const int CRYPT_E_SECURITY_SETTINGS = unchecked((int)0x80092026);
    const int TRUST_E_CERT_SIGNATURE = unchecked((int)0x80096004);

    static SignatureInfo CheckUncached(string path)
    {
        try
        {
            int rc = VerifyEmbedded(path);
            if (rc == 0) return WithSigner(new SignatureInfo { State = SigState.Valid }, path);

            if (rc is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
            {
                if (VerifyCatalog(path, out string catFile) == 0)
                    return WithSigner(new SignatureInfo { State = SigState.Valid, Catalog = true }, catFile);
                if (StorePackage(path) is { } pkg) return pkg;
                if (rc == TRUST_E_SUBJECT_FORM_UNKNOWN)
                    return new SignatureInfo { State = SigState.NotApplicable, Message = "File type does not support signatures" };
                return new SignatureInfo { State = SigState.Unsigned, Message = "No digital signature" };
            }

            var info = WithSigner(new SignatureInfo { Message = Describe(rc) }, path);
            info.State = rc switch
            {
                TRUST_E_BAD_DIGEST or TRUST_E_CERT_SIGNATURE => SigState.Invalid,
                CERT_E_EXPIRED => SigState.Expired,
                CERT_E_REVOKED or CERT_E_UNTRUSTEDROOT or CERT_E_CHAINING or TRUST_E_EXPLICIT_DISTRUST or CRYPT_E_SECURITY_SETTINGS => SigState.Untrusted,
                _ => SigState.Error
            };
            return info;
        }
        catch (Exception ex)
        {
            return new SignatureInfo { State = SigState.Error, Message = ex.Message };
        }
    }

    static string Describe(int rc) => rc switch
    {
        TRUST_E_BAD_DIGEST => "File content does not match the signature (modified after signing)",
        TRUST_E_CERT_SIGNATURE => "The certificate signature is invalid",
        CERT_E_EXPIRED => "The certificate has expired (no timestamp)",
        CERT_E_REVOKED => "The certificate has been revoked",
        CERT_E_UNTRUSTEDROOT => "The root certificate is not trusted (self-signed?)",
        CERT_E_CHAINING => "The certificate chain could not be built",
        TRUST_E_EXPLICIT_DISTRUST => "The certificate is explicitly distrusted",
        CRYPT_E_SECURITY_SETTINGS => "Blocked by security settings",
        _ => $"WinVerifyTrust code 0x{rc:X8}"
    };

    static SignatureInfo WithSigner(SignatureInfo info, string signedFile)
    {
        try
        {
            using var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFile));
            info.Signer = c.GetNameInfo(X509NameType.SimpleName, false);
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
            chain.Build(c);
            if (chain.ChainElements.Count > 0)
            {
                var root = chain.ChainElements[^1].Certificate;
                info.MicrosoftRoot = root.Subject.Contains("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
                                     && root.Subject.Contains("Root", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch { }
        return info;
    }

    /// <summary>
    /// Store/MSIX apps are signed at package level (AppxSignature.p7x), not per file. The WindowsApps folder is
    /// read-only for everyone except Windows itself, so the publisher is read from the package manifest.
    /// </summary>
    static SignatureInfo StorePackage(string path)
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + "\\";
        if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return null;
        string rest = path.Substring(root.Length);
        int slash = rest.IndexOf('\\');
        if (slash <= 0) return null;
        string pkg = root + rest.Substring(0, slash);
        string manifest = Path.Combine(pkg, "AppxManifest.xml");
        if (!File.Exists(manifest) || !File.Exists(Path.Combine(pkg, "AppxSignature.p7x"))) return null;
        string publisher = "";
        try
        {
            var m = System.Text.RegularExpressions.Regex.Match(File.ReadAllText(manifest), "Publisher=\"CN=([^,\"]+)");
            if (m.Success) publisher = m.Groups[1].Value;
        }
        catch { }
        return new SignatureInfo
        {
            State = SigState.Valid, Catalog = true, Signer = publisher,
            MicrosoftRoot = publisher.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase),
            Message = "Store/MSIX package in the protected WindowsApps folder"
        };
    }

    // ---------- WinVerifyTrust ----------

    static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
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
        public IntPtr pUnion;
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
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [DllImport("wintrust.dll")]
    static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, IntPtr data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr pgSubsystem, string hashAlgorithm, IntPtr strongHashPolicy, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint cbHash, byte[] pbHash, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint flags, ref IntPtr prevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO info, uint flags);

    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint flags);

    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint flags);

    static int Verify(uint unionChoice, IntPtr union)
    {
        var wtd = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = 2,              // WTD_UI_NONE
            fdwRevocationChecks = 0,     // WTD_REVOKE_NONE
            dwUnionChoice = unionChoice,
            pUnion = union,
            dwStateAction = 1,           // WTD_STATEACTION_VERIFY
            dwProvFlags = 0x10 | 0x1000  // no revocation check, no network retrieval
        };
        IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
        try
        {
            Marshal.StructureToPtr(wtd, p, false);
            var g = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            int rc = WinVerifyTrust(new IntPtr(-1), ref g, p);
            wtd = Marshal.PtrToStructure<WINTRUST_DATA>(p);
            wtd.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(wtd, p, false);
            WinVerifyTrust(new IntPtr(-1), ref g, p);
            return rc;
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    static int VerifyEmbedded(string path)
    {
        IntPtr pPath = Marshal.StringToHGlobalUni(path);
        IntPtr pfi = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pPath };
            Marshal.StructureToPtr(fi, pfi, false);
            return Verify(1, pfi); // WTD_CHOICE_FILE
        }
        finally { Marshal.FreeHGlobal(pfi); Marshal.FreeHGlobal(pPath); }
    }

    static int VerifyCatalog(string path, out string catFile)
    {
        foreach (var alg in new[] { "SHA256", null })
            if (TryCatalog(path, alg, out catFile) == 0) return 0;
        catFile = null;
        return -1;
    }

    static int TryCatalog(string path, string alg, out string catFile)
    {
        catFile = null;
        if (!CryptCATAdminAcquireContext2(out IntPtr hAdmin, IntPtr.Zero, alg, IntPtr.Zero, 0)) return -1;
        try
        {
            using var fs = Hashes.OpenShared(path);
            IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();
            uint cb = 0;
            CryptCATAdminCalcHashFromFileHandle2(hAdmin, hFile, ref cb, null, 0);
            if (cb == 0 || cb > 256) return -1;
            var hash = new byte[cb];
            if (!CryptCATAdminCalcHashFromFileHandle2(hAdmin, hFile, ref cb, hash, 0)) return -1;

            IntPtr prev = IntPtr.Zero;
            IntPtr hCat = CryptCATAdminEnumCatalogFromHash(hAdmin, hash, cb, 0, ref prev);
            if (hCat == IntPtr.Zero) return -1;
            try
            {
                var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(hCat, ref ci, 0)) return -1;
                catFile = ci.wszCatalogFile;

                IntPtr pCat = Marshal.StringToHGlobalUni(catFile);
                IntPtr pTag = Marshal.StringToHGlobalUni(Convert.ToHexString(hash));
                IntPtr pMem = Marshal.StringToHGlobalUni(path);
                IntPtr pHash = Marshal.AllocHGlobal((int)cb);
                IntPtr pwci = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                try
                {
                    Marshal.Copy(hash, 0, pHash, (int)cb);
                    var wci = new WINTRUST_CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                        pcwszCatalogFilePath = pCat,
                        pcwszMemberTag = pTag,
                        pcwszMemberFilePath = pMem,
                        hMemberFile = hFile,
                        pbCalculatedFileHash = pHash,
                        cbCalculatedFileHash = cb,
                        hCatAdmin = hAdmin
                    };
                    Marshal.StructureToPtr(wci, pwci, false);
                    return Verify(2, pwci); // WTD_CHOICE_CATALOG
                }
                finally
                {
                    Marshal.FreeHGlobal(pwci); Marshal.FreeHGlobal(pHash);
                    Marshal.FreeHGlobal(pMem); Marshal.FreeHGlobal(pTag); Marshal.FreeHGlobal(pCat);
                }
            }
            finally { CryptCATAdminReleaseCatalogContext(hAdmin, hCat, 0); }
        }
        catch { return -1; }
        finally { CryptCATAdminReleaseContext(hAdmin, 0); }
    }
}
