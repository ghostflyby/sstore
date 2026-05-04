namespace SecretStore;

public static class BackendFactory
{
    private static readonly List<Func<Task<ISecretStoreProvider>>> Factories = [];
    private static bool _builtInRegistered;

    public static void Register(Func<Task<ISecretStoreProvider>> factory) =>
        Factories.Add(factory);

    public static async ValueTask<ISecretStoreProvider?> CreateBestAvailableAsync()
    {
        RegisterBuiltIn();

        foreach (var factory in Factories)
        {
            var provider = await factory();
            if (await provider.IsAvailableAsync())
                return provider;
        }

        return null;
    }

    private static void RegisterBuiltIn()
    {
        if (_builtInRegistered) return;
        _builtInRegistered = true;

        Register(Backends.WindowsCredentialManagerProvider.CreateAsync);
        Register(Backends.LinuxSecretServiceProvider.CreateAsync);
        Register(Backends.MacOSKeychainProvider.CreateAsync);
    }
}
