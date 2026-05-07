using System.Runtime.InteropServices;

namespace SecretStore.Backends;

internal partial class MacOSKeychainProvider : ISecretStoreProvider
{
    private MacOSKeychainProvider()
    {
    }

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
    private const string CoreFoundationFramework = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private const string ServiceName = "sstore";
    private static readonly byte[] UserPresenceMarker = "sstore-user-presence-v1"u8.ToArray();
    private const int ErrSecSuccess = 0;
    private const int ErrSecItemNotFound = -25300;
    private const int ErrSecDuplicateItem = -25299;
    private const int ErrSecAuthFailed = -25293;
    private const int ErrSecInteractionNotAllowed = -25308;
    private const int ErrSecUserCanceled = -128;
    private const int ErrSecMissingEntitlement = -34018;
    private const uint CfStringEncodingUtf8 = 0x08000100;

    public string Name => "macOS-Keychain";

    public Task StoreAsync(string entryName, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        ArgumentNullException.ThrowIfNull(data);

        using var query = KeychainQuery.Create(entryName);
        var deleteRc = SecItemDelete(query.Handle);
        if (deleteRc == ErrSecMissingEntitlement)
            return StoreLegacyAsync(entryName, data);
        if (deleteRc is not ErrSecSuccess and not ErrSecItemNotFound)
            throw new InvalidOperationException($"SecItemDelete failed: {SecurityErrorMessage(deleteRc)}");

        var accessControl = SecAccessControlCreateWithFlags(
            IntPtr.Zero,
            SecurityConst("kSecAttrAccessibleWhenUnlockedThisDeviceOnly"),
            SecAccessControlCreateFlags.UserPresence,
            out var error);
        if (accessControl == IntPtr.Zero)
        {
            var errorMessage = ExtractCfErrorMessage(error);
            if (error != IntPtr.Zero) CFRelease(error);
            throw new SecretStoreAuthenticationException(
                $"macOS user verification is unavailable: {errorMessage}");
        }

        var secretData = CFDataCreate(IntPtr.Zero, data, data.Length);
        var markerData = CFDataCreate(IntPtr.Zero, UserPresenceMarker, UserPresenceMarker.Length);
        try
        {
            CFDictionarySetValue(query.Handle, SecurityConst("kSecValueData"), secretData);
            CFDictionarySetValue(query.Handle, SecurityConst("kSecAttrAccessControl"), accessControl);
            CFDictionarySetValue(query.Handle, SecurityConst("kSecAttrGeneric"), markerData);

            var rc = SecItemAdd(query.Handle, out var result);
            if (result != IntPtr.Zero) CFRelease(result);
            if (rc == ErrSecMissingEntitlement)
                return StoreLegacyAsync(entryName, data);
            if (rc != ErrSecSuccess)
                throw new InvalidOperationException($"SecItemAdd failed: {SecurityErrorMessage(rc)}");
        }
        finally
        {
            if (markerData != IntPtr.Zero) CFRelease(markerData);
            if (secretData != IntPtr.Zero) CFRelease(secretData);
            if (accessControl != IntPtr.Zero) CFRelease(accessControl);
        }

        return Task.CompletedTask;
    }

    public Task<byte[]?> RetrieveAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);

        using var query = KeychainQuery.Create(entryName);
        CFDictionarySetValue(query.Handle, SecurityConst("kSecReturnData"), CoreFoundationConst("kCFBooleanTrue"));
        CFDictionarySetValue(query.Handle, SecurityConst("kSecMatchLimit"), SecurityConst("kSecMatchLimitOne"));

        var rc = SecItemCopyMatching(query.Handle, out var dataRef);
        if (rc is ErrSecMissingEntitlement or ErrSecItemNotFound)
            return RetrieveLegacyAsync(entryName);
        if (IsAuthenticationFailure(rc))
            throw new SecretStoreAuthenticationException(
                "macOS user verification was canceled or is unavailable.");
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecItemCopyMatching failed: {SecurityErrorMessage(rc)}");
        try
        {
            if (dataRef == IntPtr.Zero) return Task.FromResult<byte[]?>(null);
            var length = CFDataGetLength(dataRef);
            if (length <= 0) return Task.FromResult<byte[]?>(null);
            var result = new byte[length];
            Marshal.Copy(CFDataGetBytePtr(dataRef), result, 0, length);
            return Task.FromResult<byte[]?>(result);
        }
        finally
        {
            if (dataRef != IntPtr.Zero) CFRelease(dataRef);
        }
    }

    public Task<bool> DeleteAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);

        using var query = KeychainQuery.Create(entryName);
        var rc = SecItemDelete(query.Handle);
        if (rc is ErrSecMissingEntitlement or ErrSecItemNotFound)
            return DeleteLegacyAsync(entryName);
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecItemDelete failed: {SecurityErrorMessage(rc)}");
        return Task.FromResult(true);
    }

    public Task<VaultEntryMetadata> GetMetadataAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);

        using var query = KeychainQuery.Create(entryName);
        CFDictionarySetValue(query.Handle, SecurityConst("kSecReturnAttributes"),
            CoreFoundationConst("kCFBooleanTrue"));
        CFDictionarySetValue(query.Handle, SecurityConst("kSecMatchLimit"), SecurityConst("kSecMatchLimitOne"));

        var rc = SecItemCopyMatching(query.Handle, out var attributes);
        if (rc is ErrSecMissingEntitlement or ErrSecItemNotFound)
            return Task.FromResult(FindLegacyItem(entryName, out _)
                ? VaultEntryMetadata.UserVerified
                : VaultEntryMetadata.Missing);
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecItemCopyMatching failed: {SecurityErrorMessage(rc)}");
        try
        {
            var accessControl = CFDictionaryGetValue(attributes, SecurityConst("kSecAttrAccessControl"));
            var marker = CFDictionaryGetValue(attributes, SecurityConst("kSecAttrGeneric"));
            return Task.FromResult(accessControl != IntPtr.Zero || HasUserPresenceMarker(marker)
                ? VaultEntryMetadata.UserVerified
                : VaultEntryMetadata.Unverified);
        }
        finally
        {
            if (attributes != IntPtr.Zero) CFRelease(attributes);
        }
    }

    public async Task<bool> ContainsAsync(string entryName)
    {
        return (await GetMetadataAsync(entryName)).Exists;
    }

    [Flags]
    private enum SecAccessControlCreateFlags : uint
    {
        UserPresence = 1 << 0
    }

    private sealed class KeychainQuery : IDisposable
    {
        private readonly IntPtr service;
        private readonly IntPtr account;

        private KeychainQuery(IntPtr handle, IntPtr service, IntPtr account)
        {
            Handle = handle;
            this.service = service;
            this.account = account;
        }

        public IntPtr Handle { get; }

        public static KeychainQuery Create(string entryName)
        {
            var handle = CFDictionaryCreateMutable(IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero);
            var service = CFStringCreateWithCString(IntPtr.Zero, ServiceName, CfStringEncodingUtf8);
            var account = CFStringCreateWithCString(IntPtr.Zero, entryName, CfStringEncodingUtf8);

            CFDictionarySetValue(handle, SecurityConst("kSecClass"), SecurityConst("kSecClassGenericPassword"));
            CFDictionarySetValue(handle, SecurityConst("kSecAttrService"), service);
            CFDictionarySetValue(handle, SecurityConst("kSecAttrAccount"), account);
            CFDictionarySetValue(handle, SecurityConst("kSecUseDataProtectionKeychain"),
                CoreFoundationConst("kCFBooleanTrue"));

            return new KeychainQuery(handle, service, account);
        }

        public void Dispose()
        {
            if (Handle != IntPtr.Zero) CFRelease(Handle);
            if (service != IntPtr.Zero) CFRelease(service);
            if (account != IntPtr.Zero) CFRelease(account);
        }
    }

    private static bool HasUserPresenceMarker(IntPtr dataRef)
    {
        if (dataRef == IntPtr.Zero) return false;
        var length = CFDataGetLength(dataRef);
        if (length != UserPresenceMarker.Length) return false;
        var data = new byte[length];
        Marshal.Copy(CFDataGetBytePtr(dataRef), data, 0, length);
        return data.AsSpan().SequenceEqual(UserPresenceMarker);
    }

    private static bool IsAuthenticationFailure(int status)
    {
        return status is ErrSecUserCanceled or ErrSecAuthFailed or ErrSecInteractionNotAllowed;
    }

    private Task StoreLegacyAsync(string entryName, byte[] data)
    {
        if (FindLegacyItem(entryName, out var existingRef))
            SecKeychainItemDelete(existingRef);

        var rc = SecKeychainAddGenericPassword(
            IntPtr.Zero, (uint)ServiceName.Length, ServiceName,
            (uint)entryName.Length, entryName, (uint)data.Length, data, out var itemRef);
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecKeychainAddGenericPassword failed: {SecurityErrorMessage(rc)}");
        if (itemRef != IntPtr.Zero) CFRelease(itemRef);
        return Task.CompletedTask;
    }

    private Task<byte[]?> RetrieveLegacyAsync(string entryName)
    {
        var rc = SecKeychainFindGenericPassword(
            IntPtr.Zero, (uint)ServiceName.Length, ServiceName,
            (uint)entryName.Length, entryName, out var passwordLength, out var passwordData, out _);
        if (rc == ErrSecItemNotFound) return Task.FromResult<byte[]?>(null);
        if (IsAuthenticationFailure(rc))
            throw new SecretStoreAuthenticationException(
                "macOS user verification was canceled or is unavailable.");
        if (rc != ErrSecSuccess)
            throw new InvalidOperationException($"SecKeychainFindGenericPassword failed: {SecurityErrorMessage(rc)}");
        try
        {
            if (passwordData == IntPtr.Zero || passwordLength == 0) return Task.FromResult<byte[]?>(null);
            var result = new byte[passwordLength];
            Marshal.Copy(passwordData, result, 0, (int)passwordLength);
            return Task.FromResult<byte[]?>(result);
        }
        finally
        {
            if (passwordData != IntPtr.Zero) SecKeychainItemFreeContent(IntPtr.Zero, passwordData);
        }
    }

    private static Task<bool> DeleteLegacyAsync(string entryName)
    {
        var rc = SecKeychainFindGenericPassword(
            IntPtr.Zero, (uint)ServiceName.Length, ServiceName,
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

    private static bool FindLegacyItem(string entryName, out IntPtr itemRef)
    {
        var rc = SecKeychainFindGenericPassword(
            IntPtr.Zero, (uint)ServiceName.Length, ServiceName,
            (uint)entryName.Length, entryName, out _, out var passwordData, out itemRef);
        if (passwordData != IntPtr.Zero) SecKeychainItemFreeContent(IntPtr.Zero, passwordData);
        return rc == ErrSecSuccess && itemRef != IntPtr.Zero;
    }

    private static IntPtr SecurityConst(string name)
    {
        return NativeConst(SecurityFramework, name);
    }

    private static IntPtr CoreFoundationConst(string name)
    {
        return NativeConst(CoreFoundationFramework, name);
    }

    private static IntPtr NativeConst(string libraryPath, string name)
    {
        var library = NativeLibrary.Load(libraryPath);
        var symbol = NativeLibrary.GetExport(library, name);
        return Marshal.ReadIntPtr(symbol);
    }

    [LibraryImport(SecurityFramework)]
    private static partial IntPtr SecAccessControlCreateWithFlags(
        IntPtr allocator,
        IntPtr protection,
        SecAccessControlCreateFlags flags,
        out IntPtr error);

    [LibraryImport(SecurityFramework)]
    private static partial int SecItemAdd(IntPtr query, out IntPtr result);

    [LibraryImport(SecurityFramework)]
    private static partial int SecItemCopyMatching(IntPtr query, out IntPtr result);

    [LibraryImport(SecurityFramework)]
    private static partial int SecItemDelete(IntPtr query);

    [LibraryImport(SecurityFramework, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int SecKeychainAddGenericPassword(
        IntPtr keychain,
        uint serviceNameLength,
        string serviceName,
        uint accountNameLength,
        string accountName,
        uint passwordLength,
        [In] byte[] passwordData,
        out IntPtr itemRef);

    [LibraryImport(SecurityFramework, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int SecKeychainFindGenericPassword(
        IntPtr keychain,
        uint serviceNameLength,
        string serviceName,
        uint accountNameLength,
        string accountName,
        out uint passwordLength,
        out IntPtr passwordData,
        out IntPtr itemRef);

    [LibraryImport(SecurityFramework)]
    private static partial int SecKeychainItemDelete(IntPtr itemRef);

    [LibraryImport(SecurityFramework)]
    private static partial void SecKeychainItemFreeContent(IntPtr attrList, IntPtr data);

    [LibraryImport(CoreFoundationFramework, StringMarshalling = StringMarshalling.Utf8)]
    private static partial IntPtr CFStringCreateWithCString(IntPtr allocator, string value, uint encoding);

    [LibraryImport(CoreFoundationFramework)]
    private static partial IntPtr CFDictionaryCreateMutable(
        IntPtr allocator,
        long capacity,
        IntPtr keyCallbacks,
        IntPtr valueCallbacks);

    [LibraryImport(CoreFoundationFramework)]
    private static partial void CFDictionarySetValue(IntPtr dictionary, IntPtr key, IntPtr value);

    [LibraryImport(CoreFoundationFramework)]
    private static partial IntPtr CFDictionaryGetValue(IntPtr dictionary, IntPtr key);

    [LibraryImport(CoreFoundationFramework)]
    private static partial IntPtr CFDataCreate(IntPtr allocator, byte[] bytes, long length);

    [LibraryImport(CoreFoundationFramework)]
    private static partial int CFDataGetLength(IntPtr data);

    [LibraryImport(CoreFoundationFramework)]
    private static partial IntPtr CFDataGetBytePtr(IntPtr data);

    [LibraryImport(CoreFoundationFramework)]
    private static partial void CFRelease(IntPtr cf);

    [LibraryImport(CoreFoundationFramework)]
    private static partial IntPtr CFErrorCopyDescription(IntPtr error);

    [LibraryImport(CoreFoundationFramework)]
    private static partial IntPtr CFStringGetCStringPtr(IntPtr cfString, uint encoding);

    private static string ExtractCfErrorMessage(IntPtr error)
    {
        if (error == IntPtr.Zero) return "unknown error";
        var description = CFErrorCopyDescription(error);
        if (description == IntPtr.Zero) return "unknown error";
        var ptr = CFStringGetCStringPtr(description, CfStringEncodingUtf8);
        if (ptr != IntPtr.Zero)
            return Marshal.PtrToStringUTF8(ptr) ?? "unknown error";
        return "unknown error";
    }


    private static string SecurityErrorMessage(int status)
    {
        return status switch
        {
            ErrSecSuccess => "Success",
            ErrSecItemNotFound => "Item not found",
            ErrSecDuplicateItem => "Duplicate item",
            ErrSecMissingEntitlement => "Missing entitlement",
            -25291 => "Not a signed or trusted app",
            ErrSecAuthFailed => "Authentication failed",
            ErrSecInteractionNotAllowed => "Interaction not allowed (Keychain access denied)",
            ErrSecUserCanceled => "User cancelled",
            _ => $"OSStatus {status}"
        };
    }
}