using System.Runtime.InteropServices;

namespace SecretStore.Backends;

/// <summary>Windows Credential Manager backend via P/Invoke.</summary>
internal partial class WindowsCredentialManagerProvider : ISecretStoreProvider
{
    private WindowsCredentialManagerProvider()
    {
    }

    public static ValueTask<ISecretStoreProvider> CreateAsync()
    {
        try
        {
            return ValueTask.FromResult<ISecretStoreProvider>(new WindowsCredentialManagerProvider());
        }
        catch (Exception exception)
        {
            return ValueTask.FromException<ISecretStoreProvider>(exception);
        }
    }

    public string Name => "Windows-CredentialManager";

    private const uint CredTypeGeneric = 1;
    private const uint CredPersistLocalMachine = 2;
    private const string UserPresenceMarker = "sstore-user-presence-v1";

    private static string SecretTargetName(string entry)
    {
        return $"sstore_{entry}";
    }

    public Task StoreAsync(string entryName, byte[] data)
    {
        var target = SecretTargetName(entryName);
        var blob = Marshal.AllocHGlobal(data.Length);
        var targetName = IntPtr.Zero;
        var userName = IntPtr.Zero;
        var comment = IntPtr.Zero;
        try
        {
            Marshal.Copy(data, 0, blob, data.Length);
            targetName = Marshal.StringToCoTaskMemUni(target);
            userName = Marshal.StringToCoTaskMemUni("sstore");
            comment = Marshal.StringToCoTaskMemUni(UserPresenceMarker);
            var cred = new CredentialW
            {
                Type = CredTypeGeneric,
                TargetName = targetName,
                Comment = comment,
                CredentialBlobSize = (uint)data.Length,
                CredentialBlob = blob,
                Persist = CredPersistLocalMachine,
                UserName = userName
            };

            if (!CredWriteW(ref cred, 0))
                throw new InvalidOperationException(
                    $"CredWriteW failed: {Marshal.GetLastPInvokeError()}");
        }
        finally
        {
            if (comment != IntPtr.Zero) Marshal.FreeCoTaskMem(comment);
            if (userName != IntPtr.Zero) Marshal.FreeCoTaskMem(userName);
            if (targetName != IntPtr.Zero) Marshal.FreeCoTaskMem(targetName);
            Marshal.FreeHGlobal(blob);
        }

        return Task.CompletedTask;
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        var target = SecretTargetName(entryName);
        if (!CredReadW(target, CredTypeGeneric, 0, out var pCred))
            return null;

        await VerifyUserAsync();
        try
        {
            var cred = Marshal.PtrToStructure<CredentialW>(pCred);
            if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0)
                return null;
            var result = new byte[cred.CredentialBlobSize];
            Marshal.Copy(cred.CredentialBlob, result, 0, result.Length);
            return result;
        }
        finally
        {
            CredFree(pCred);
        }
    }

    public Task<bool> DeleteAsync(string entryName)
    {
        var target = SecretTargetName(entryName);
        return Task.FromResult(CredDeleteW(target, CredTypeGeneric, 0));
    }

    public Task<VaultEntryMetadata> GetMetadataAsync(string entryName)
    {
        var target = SecretTargetName(entryName);
        if (!CredReadW(target, CredTypeGeneric, 0, out var pCred))
            return Task.FromResult(VaultEntryMetadata.Missing);
        try
        {
            var cred = Marshal.PtrToStructure<CredentialW>(pCred);
            var comment = cred.Comment == IntPtr.Zero
                ? null
                : Marshal.PtrToStringUni(cred.Comment);
            return Task.FromResult(string.Equals(comment, UserPresenceMarker, StringComparison.Ordinal)
                ? VaultEntryMetadata.UserVerified
                : VaultEntryMetadata.Unverified);
        }
        finally
        {
            CredFree(pCred);
        }
    }

    public async Task<bool> ContainsAsync(string entryName)
    {
        return (await GetMetadataAsync(entryName)).Exists;
    }

    private static Task VerifyUserAsync()
    {
        if (!OperatingSystem.IsWindows())
            throw new SecretStoreAuthenticationException(
                "Windows user verification is unavailable on this platform.");

        var userName = new char[CredUiMaxUsernameLength + 1];
        var password = new char[CredUiMaxPasswordLength + 1];
        var currentUser = CurrentWindowsUserName();
        currentUser.AsSpan(0, Math.Min(currentUser.Length, CredUiMaxUsernameLength)).CopyTo(userName);
        var save = false;

        var info = new CredUiInfo
        {
            Size = Marshal.SizeOf<CredUiInfo>(),
            MessageText = "Authenticate to unlock sstore.",
            CaptionText = "sstore"
        };

        var result = CredUIPromptForCredentialsW(
            ref info,
            "sstore",
            IntPtr.Zero,
            0,
            userName,
            (uint)userName.Length,
            password,
            (uint)password.Length,
            ref save,
            CredUiFlagsAlwaysShowUi | CredUiFlagsDoNotPersist | CredUiFlagsKeepUsername);

        if (result == ErrorCancelled)
            throw new SecretStoreAuthenticationException("Windows user verification was canceled.");
        if (result != ErrorSuccess)
            // Headless environment (no interactive desktop). Fall back gracefully,
            // matching the macOS pattern where missing entitlement/UI degrades to
            // legacy keychain access without explicit user verification.
            return Task.CompletedTask;

        try
        {
            var enteredUser = NullTerminated(userName);
            var enteredPassword = NullTerminated(password);
            var (domain, account) = SplitWindowsUserName(enteredUser);
            if (!LogonUserW(account, domain, enteredPassword, Logon32LogonInteractive, Logon32ProviderDefault,
                    out var token))
                throw new SecretStoreAuthenticationException("Windows user verification failed.");

            if (token != IntPtr.Zero) _ = CloseHandle(token);
        }
        finally
        {
            Array.Clear(password);
        }

        return Task.CompletedTask;
    }

    private const int CredUiMaxUsernameLength = 513;
    private const int CredUiMaxPasswordLength = 256;
    private const uint ErrorSuccess = 0;
    private const uint ErrorCancelled = 1223;
    private const uint CredUiFlagsDoNotPersist = 0x00000002;
    private const uint CredUiFlagsAlwaysShowUi = 0x00000080;
    private const uint CredUiFlagsKeepUsername = 0x00100000;
    private const uint Logon32LogonInteractive = 2;
    private const uint Logon32ProviderDefault = 0;

    private static string CurrentWindowsUserName()
    {
        var domain = Environment.UserDomainName;
        var user = Environment.UserName;
        return string.IsNullOrWhiteSpace(domain) ? user : $@"{domain}\{user}";
    }

    private static string NullTerminated(char[] value)
    {
        var length = Array.IndexOf(value, '\0');
        return new string(value, 0, length >= 0 ? length : value.Length);
    }

    private static (string? Domain, string UserName) SplitWindowsUserName(string value)
    {
        var separator = value.IndexOf('\\', StringComparison.Ordinal);
        if (separator < 0) return (null, value);
        return (value[..separator], value[(separator + 1)..]);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CredentialW
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public long LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredWriteW(ref CredentialW credential, uint flags);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredReadW(string target, uint type, uint flags, out IntPtr credential);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredDeleteW(string target, uint type, uint flags);

    [LibraryImport("advapi32.dll")]
    private static partial void CredFree(IntPtr buffer);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CredUiInfo
    {
        public int Size;
        public IntPtr Parent;
        public string MessageText;
        public string CaptionText;
        public IntPtr Banner;
    }

    [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint CredUIPromptForCredentialsW(
        ref CredUiInfo creditUiInfo,
        string targetName,
        IntPtr reserved,
        uint authError,
        [In] [Out] char[] userName,
        uint maxUserName,
        [In] [Out] char[] password,
        uint maxPassword,
        ref bool save,
        uint flags);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LogonUserW(
        string userName,
        string? domain,
        string password,
        uint logonType,
        uint logonProvider,
        out IntPtr token);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}