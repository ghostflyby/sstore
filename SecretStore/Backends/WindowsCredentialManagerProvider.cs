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

    private static string SecretTargetName(string entry) => $"sstore_{entry}";

    public Task StoreAsync(string entryName, byte[] data)
    {
        var target = SecretTargetName(entryName);
        var blob = Marshal.AllocHGlobal(data.Length);
        try
        {
            Marshal.Copy(data, 0, blob, data.Length);
            var cred = new CredentialW
            {
                Type = CredTypeGeneric,
                TargetName = Marshal.StringToCoTaskMemUni(target),
                CredentialBlobSize = (uint)data.Length,
                CredentialBlob = blob,
                Persist = CredPersistLocalMachine,
                UserName = Marshal.StringToCoTaskMemUni("sstore")
            };

            if (!CredWriteW(ref cred, 0))
                throw new InvalidOperationException(
                    $"CredWriteW failed: {Marshal.GetLastPInvokeError()}");

            Marshal.FreeCoTaskMem(cred.TargetName);
            Marshal.FreeCoTaskMem(cred.UserName);
        }
        finally
        {
            Marshal.FreeHGlobal(blob);
        }

        return Task.CompletedTask;
    }

    public Task<byte[]?> RetrieveAsync(string entryName)
    {
        var target = SecretTargetName(entryName);
        if (!CredReadW(target, CredTypeGeneric, 0, out var pCred))
            return Task.FromResult<byte[]?>(null);
        try
        {
            var cred = Marshal.PtrToStructure<CredentialW>(pCred);
            if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0)
                return Task.FromResult<byte[]?>(null);
            var result = new byte[cred.CredentialBlobSize];
            Marshal.Copy(cred.CredentialBlob, result, 0, result.Length);
            return Task.FromResult<byte[]?>(result);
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

    public async Task<bool> ContainsAsync(string entryName) =>
        await RetrieveAsync(entryName) is not null;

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
}