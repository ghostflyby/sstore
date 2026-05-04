using System.Runtime.InteropServices;
using System.Text;

namespace SecretStore.Backends;

/// <summary>Windows Credential Manager backend via P/Invoke.</summary>
public partial class WindowsCredentialManagerProvider : ISecretStoreProvider
{
    public string Name => "Windows-CredentialManager";
    public bool IsAvailable => RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

    private const uint CRED_TYPE_GENERIC = 1;
    private const uint CRED_PERSIST_LOCAL_MACHINE = 2;

    private static string TargetName(string entry) => $"sstore_{entry}";

    public Task StoreAsync(string entryName, byte[] data)
    {
        var target = TargetName(entryName);
        var blob = Marshal.AllocHGlobal(data.Length);
        try
        {
            Marshal.Copy(data, 0, blob, data.Length);

            var cred = new CREDENTIALW
            {
                Type = CRED_TYPE_GENERIC,
                TargetName = Marshal.StringToCoTaskMemUni(target),
                CredentialBlobSize = (uint)data.Length,
                CredentialBlob = blob,
                Persist = CRED_PERSIST_LOCAL_MACHINE,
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
        var target = TargetName(entryName);
        if (!CredReadW(target, CRED_TYPE_GENERIC, 0, out var pCred))
            return Task.FromResult<byte[]?>(null);

        try
        {
            var cred = Marshal.PtrToStructure<CREDENTIALW>(pCred);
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
        var target = TargetName(entryName);
        return Task.FromResult(CredDeleteW(target, CRED_TYPE_GENERIC, 0));
    }

    public async Task<bool> ContainsAsync(string entryName) =>
        await RetrieveAsync(entryName) is not null;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIALW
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
    private static partial bool CredWriteW(ref CREDENTIALW credential, uint flags);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredReadW(string target, uint type, uint flags, out IntPtr credential);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredDeleteW(string target, uint type, uint flags);

    [LibraryImport("advapi32.dll")]
    private static partial void CredFree(IntPtr buffer);
}
