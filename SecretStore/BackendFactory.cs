using SecretStore.Backends;

namespace SecretStore;

public static class BackendFactory
{
    public static async ValueTask<ISecretStoreProvider> CreateBestAvailableAsync()
    {
#if WINDOWS
        return await WindowsCredentialManagerProvider.CreateAsync();
#elif LINUX
        return await LinuxSecretServiceProvider.CreateAsync();
#elif MACOS
        return await MacOSKeychainProvider.CreateAsync();
#endif
    }
}