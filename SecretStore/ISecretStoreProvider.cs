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

    Task StoreAsync(string entryName, byte[] data);
    Task<byte[]?> RetrieveAsync(string entryName);
    Task<bool> DeleteAsync(string entryName);
    Task<bool> ContainsAsync(string entryName);
}