using SecretStore.Backends;

namespace SecretStore;

public interface ISecretStoreProvider
{
    string Name { get; }

    static virtual ValueTask<ISecretStoreProvider> CreateAsync()
    {
#if WINDOWS
        return WindowsCredentialManagerProvider.CreateAsync();
#elif LINUX
        return LinuxSecretServiceProvider.CreateAsync();
#elif MACOS
        return MacOSKeychainProvider.CreateAsync();
#endif
    }

    /// <summary>
    /// Store a secret so future retrieval requires platform user verification when the backend supports it.
    /// </summary>
    Task StoreAsync(string entryName, byte[] data);

    /// <summary>
    /// Retrieve a secret. Implementations must perform platform user verification before returning protected data.
    /// </summary>
    Task<byte[]?> RetrieveAsync(string entryName);

    Task<bool> DeleteAsync(string entryName);

    /// <summary>
    /// Return prompt-free entry metadata. This must not retrieve the secret or trigger user verification.
    /// </summary>
    Task<VaultEntryMetadata> GetMetadataAsync(string entryName);

    /// <summary>
    /// Return whether an entry exists without retrieving the secret or triggering user verification.
    /// </summary>
    Task<bool> ContainsAsync(string entryName);
}