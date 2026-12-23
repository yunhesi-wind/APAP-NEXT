using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;

namespace Apap.ChildSession;

internal static class RdpCredentials
{
    internal const string ApapTarget = "apap/child-session/localhost";
    private static readonly string[] Targets = [ApapTarget, "TERMSRV/localhost", "ok-script/child-session/localhost"];
    internal sealed record Login(string User, string Password, bool Save, string? Source);

    internal static Login? Get(ISet<string> rejected)
    {
        foreach (string target in Targets)
        {
            if (rejected.Contains(target)) continue;
            foreach (uint credType in new uint[] { 1, 2 }) // CRED_TYPE_GENERIC, CRED_TYPE_DOMAIN_PASSWORD
            {
                if (!CredReadW(target, credType, 0, out IntPtr handle)) continue;
                try
                {
                    var value = Marshal.PtrToStructure<Credential>(handle);
                    if (string.IsNullOrWhiteSpace(value.User)) continue;
                    string password = string.Empty;
                    if (value.Blob != IntPtr.Zero && value.BlobSize > 0)
                    {
                        byte[] bytes = new byte[value.BlobSize];
                        Marshal.Copy(value.Blob, bytes, 0, bytes.Length);
                        password = (bytes.Length % 2 == 0)
                            ? Encoding.Unicode.GetString(bytes).TrimEnd('\0')
                            : Encoding.UTF8.GetString(bytes).TrimEnd('\0');
                    }
                    if (password.Length != 0 || target == ApapTarget || target == "ok-script/child-session/localhost")
                        return new(value.User, password, false, target);
                }
                finally { CredFree(handle); }
            }
        }

        string lockedUser = ResolveCurrentAccountName();
        IntPtr inBuffer = IntPtr.Zero;
        uint inSize = 0;
        if (!string.IsNullOrWhiteSpace(lockedUser))
        {
            CredPackAuthenticationBufferW(0, lockedUser, string.Empty, IntPtr.Zero, ref inSize);
            if (inSize > 0)
            {
                inBuffer = Marshal.AllocHGlobal((int)inSize);
                if (!CredPackAuthenticationBufferW(0, lockedUser, string.Empty, inBuffer, ref inSize))
                {
                    Marshal.FreeHGlobal(inBuffer);
                    inBuffer = IntPtr.Zero;
                    inSize = 0;
                }
            }
        }

        var info = new PromptInfo
        {
            Size = Marshal.SizeOf<PromptInfo>(),
            Caption = "APAP — 本地账户登录",
            Message = "请输入您的本地 Windows 账户密码（非 Windows Hello PIN 码）以登录本地子会话。"
        };
        uint package = 0;
        bool save = true;
        uint flags = 0x00000001 | 0x00000002; // CREDUIWIN_GENERIC | CREDUIWIN_CHECKBOX
        if (inBuffer != IntPtr.Zero && inSize > 0)
            flags |= 0x00000020; // CREDUIWIN_IN_CRED_ONLY

        IntPtr buffer = IntPtr.Zero;
        uint size = 0;
        try
        {
            uint status = CredUIPromptForWindowsCredentialsW(ref info, 0, ref package, inBuffer, inSize,
                out buffer, out size, ref save, flags);
            if (status == 1223) return null;
            if (status != 0) throw new Win32Exception((int)status);

            uint userLen = 512, domainLen = 512, passwordLen = 1024;
            var user = new StringBuilder((int)userLen);
            var domain = new StringBuilder((int)domainLen);
            var password = new StringBuilder((int)passwordLen);
            if (!CredUnPackAuthenticationBufferW(0, buffer, size, user, ref userLen, domain, ref domainLen,
                password, ref passwordLen))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            string account = !string.IsNullOrWhiteSpace(lockedUser)
                ? lockedUser
                : (domain.Length != 0 && !user.ToString().Contains('\\') && !user.ToString().Contains('@')
                    ? domain + "\\" + user
                    : user.ToString());
            if (string.IsNullOrWhiteSpace(account))
                throw new InvalidOperationException("A Windows account is required.");
            return new(account, password.ToString(), save, null);
        }
        finally
        {
            if (inBuffer != IntPtr.Zero) Marshal.FreeHGlobal(inBuffer);
            if (buffer != IntPtr.Zero)
            {
                for (int i = 0; i < size; i++) Marshal.WriteByte(buffer, i, 0);
                Marshal.FreeCoTaskMem(buffer);
            }
        }
    }

    private static string ResolveCurrentAccountName()
    {
        string user = Environment.UserName?.Trim() ?? string.Empty;
        string domain = Environment.UserDomainName?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(user)) return string.Empty;
        return string.IsNullOrWhiteSpace(domain) ? user : $"{domain}\\{user}";
    }

    internal static void Save(Login login)
    {
        IntPtr password = Marshal.StringToCoTaskMemUni(login.Password);
        try
        {
            var credential = new Credential
            {
                Type = 1,
                Target = ApapTarget,
                Persist = 2, // This Windows user, on this machine.
                User = login.User,
                Blob = password,
                BlobSize = login.Password.Length * 2
            };
            if (!CredWriteW(ref credential, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { Marshal.ZeroFreeCoTaskMemUnicode(password); }
    }

    internal static void TrustLocalCertificate()
    {
        using var listener = Registry.LocalMachine.OpenSubKey(
            @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
        byte[]? thumbprint = listener?.GetValue("SSLCertificateSHA1Hash") as byte[];

        byte[]? hash = null;
        foreach (string storeName in thumbprint is null ? new[] { "Remote Desktop" } : new[] { "My", "Remote Desktop" })
        {
            using var store = new X509Store(storeName, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var certificates = store.Certificates;
            try
            {
                var cert = certificates
                    .Where(cert => thumbprint is null || cert.GetCertHash().AsSpan().SequenceEqual(thumbprint))
                    .Where(cert => cert.NotBefore <= DateTime.Now && cert.NotAfter > DateTime.Now)
                    .OrderByDescending(cert => cert.NotBefore).FirstOrDefault();
                if (cert is null) continue;
                hash = cert.GetCertHash(HashAlgorithmName.SHA256);
                break;
            }
            finally { foreach (var cert in certificates) cert.Dispose(); }
        }
        if (hash is null) throw new InvalidOperationException("The local Remote Desktop TLS certificate was not found.");
        using var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Terminal Server Client\Servers\localhost");
        if (key.GetValue("CertHash") is not byte[] previous || !previous.AsSpan().SequenceEqual(hash))
            key.SetValue("CertHash", hash, RegistryValueKind.Binary);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public uint Flags, Type;
        public string? Target, Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public int BlobSize;
        public IntPtr Blob;
        public uint Persist, AttributeCount;
        public IntPtr Attributes;
        public string? Alias, User;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PromptInfo
    {
        public int Size;
        public IntPtr Owner;
        public string? Message, Caption;
        public IntPtr Banner;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CredReadW(string target, uint type, uint flags, out IntPtr credential);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CredWriteW(ref Credential credential, uint flags);
    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr credential);
    [DllImport("credui.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CredUIPromptForWindowsCredentialsW(ref PromptInfo info, uint error, ref uint package,
        IntPtr input, uint inputSize, out IntPtr output, out uint outputSize, ref bool save, uint flags);
    [DllImport("credui.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CredPackAuthenticationBufferW(uint flags, string user, string password,
        IntPtr buffer, ref uint size);
    [DllImport("credui.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CredUnPackAuthenticationBufferW(uint flags, IntPtr buffer, uint size,
        StringBuilder user, ref uint userLength, StringBuilder domain, ref uint domainLength,
        StringBuilder password, ref uint passwordLength);
}
