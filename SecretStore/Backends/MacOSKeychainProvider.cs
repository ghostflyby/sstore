using System.Runtime.InteropServices;

namespace SecretStore.Backends;

internal partial class MacOSKeychainProvider : ISecretStoreProvider
{
    private MacOSKeychainProvider() { }

    public static ValueTask<ISecretStoreProvider> CreateAsync()
    {
        try
        {
            return ValueTask.FromResult<ISecretStoreProvider>(new MacOSKeychainProvider());
        }
        catch (Exception exception)
        {
            return ValueTask.FromException<ISecretStoreProvider>(exception);
        }
    }

    private const string SecurityFramework = "/System/Library/Frameworks/Security.framework/Security";
    private const int ErrSecSuccess = 0;
    private const int ErrSecItemNotFound = -25300;

    public string Name => "macOS-Keychain";

    public Task StoreAsync(string entryName, byte[] data)
    {
        if (FindItem(entryName, out var existingRef))
            SecKeychainItemDelete(existingRef);
        var rc = SecKeychainAddGenericPassword(
            IntPtr.Zero, (uint)"sstore".Length, "sstore",
            (uint)entryName.Length, entryName, (uint)data.Length, data, out var itemRef);
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecKeychainAddGenericPassword failed: {SecurityErrorMessage(rc)}");
        if (itemRef != IntPtr.Zero) CFRelease(itemRef);
        return Task.CompletedTask;
    }

    public Task<byte[]?> RetrieveAsync(string entryName)
    {
        var rc = SecKeychainFindGenericPassword(
            IntPtr.Zero, (uint)"sstore".Length, "sstore",
            (uint)entryName.Length, entryName, out var passwordLength, out var passwordData, out _);
        if (rc == ErrSecItemNotFound) return Task.FromResult<byte[]?>(null);
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecKeychainFindGenericPassword failed: {SecurityErrorMessage(rc)}");
        try
        {
            if (passwordData == IntPtr.Zero || passwordLength == 0) return Task.FromResult<byte[]?>(null);
            var result = new byte[passwordLength];
            Marshal.Copy(passwordData, result, 0, (int)passwordLength);
            return Task.FromResult<byte[]?>(result);
        }
        finally { if (passwordData != IntPtr.Zero) SecKeychainItemFreeContent(IntPtr.Zero, passwordData); }
    }

    public Task<bool> DeleteAsync(string entryName)
    {
        var rc = SecKeychainFindGenericPassword(
            IntPtr.Zero, (uint)"sstore".Length, "sstore",
            (uint)entryName.Length, entryName, out _, out var passwordData, out var itemRef);
        if (rc == ErrSecItemNotFound) return Task.FromResult(false);
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecKeychainFindGenericPassword failed: {SecurityErrorMessage(rc)}");
        try
        {
            if (itemRef == IntPtr.Zero) return Task.FromResult(false);
            return Task.FromResult(SecKeychainItemDelete(itemRef) == ErrSecSuccess);
        }
        finally
        {
            if (passwordData != IntPtr.Zero) SecKeychainItemFreeContent(IntPtr.Zero, passwordData);
            if (itemRef != IntPtr.Zero) CFRelease(itemRef);
        }
    }

    public async Task<bool> ContainsAsync(string entryName) =>
        await RetrieveAsync(entryName) is not null;

    [LibraryImport(SecurityFramework, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int SecKeychainAddGenericPassword(
        IntPtr keychain, uint serviceNameLength, string serviceName,
        uint accountNameLength, string accountName, uint passwordLength,
        [In] byte[] passwordData, out IntPtr itemRef);

    [LibraryImport(SecurityFramework, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int SecKeychainFindGenericPassword(
        IntPtr keychain, uint serviceNameLength, string serviceName,
        uint accountNameLength, string accountName,
        out uint passwordLength, out IntPtr passwordData, out IntPtr itemRef);

    [LibraryImport(SecurityFramework)]
    private static partial int SecKeychainItemDelete(IntPtr itemRef);
    [LibraryImport(SecurityFramework)]
    private static partial void SecKeychainItemFreeContent(IntPtr attrList, IntPtr data);
    [LibraryImport("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")]
    private static partial void CFRelease(IntPtr cf);

    private static bool FindItem(string entryName, out IntPtr itemRef)
    {
        var rc = SecKeychainFindGenericPassword(
            IntPtr.Zero, (uint)"sstore".Length, "sstore",
            (uint)entryName.Length, entryName, out _, out var passwordData, out itemRef);
        if (passwordData != IntPtr.Zero) SecKeychainItemFreeContent(IntPtr.Zero, passwordData);
        return rc == ErrSecSuccess && itemRef != IntPtr.Zero;
    }

    private static string SecurityErrorMessage(int status) => status switch
    {
        ErrSecSuccess => "Success",
        ErrSecItemNotFound => "Item not found",
        -25291 => "Not a signed or trusted app",
        -25293 => "Interaction not allowed (Keychain access denied)",
        -25308 => "User cancelled",
        _ => $"OSStatus {status}"
    };
}
