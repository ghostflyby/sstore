namespace SecretStore;

public static class BackendFactory
{
    private static readonly List<Func<Task<ISecretStoreProvider?>>> Factories = [];
    private static bool _builtInRegistered;

    public static void Register(Func<Task<ISecretStoreProvider?>> factory) =>
        Factories.Add(factory);

    public static async ValueTask<ISecretStoreProvider?> CreateBestAvailableAsync()
    {
        RegisterBuiltIn();

        foreach (var factory in Factories)
        {
            var provider = await factory();
            if (provider is not null)
                return provider;
        }

        return null;
    }

    private static void RegisterBuiltIn()
    {
        if (_builtInRegistered) return;
        _builtInRegistered = true;

        Register(static () => Backends.WindowsCredentialManagerProvider.CreateAsync());
        Register(static () => Backends.LinuxSecretServiceProvider.CreateAsync());
        Register(static () => Backends.MacOSKeychainProvider.CreateAsync());
    }
}
