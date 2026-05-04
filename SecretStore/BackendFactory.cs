namespace SecretStore;

/// <summary>Registry for platform vault providers.</summary>
public static class BackendFactory
{
    private static readonly List<Func<ISecretStoreProvider>> Factories = [];
    private static bool _builtInRegistered;

    /// <summary>Register a provider factory. Providers are checked in registration order.</summary>
    public static void Register(Func<ISecretStoreProvider> factory) =>
        Factories.Add(factory);

    /// <summary>Create the first available provider, or null if none apply.</summary>
    public static async ValueTask<ISecretStoreProvider?> CreateBestAvailableAsync()
    {
        RegisterBuiltIn();

        foreach (var factory in Factories)
        {
            var provider = factory();
            if (await provider.IsAvailableAsync())
                return provider;
        }

        return null;
    }

    private static void RegisterBuiltIn()
    {
        if (_builtInRegistered) return;
        _builtInRegistered = true;

        Register(() => new Backends.WindowsCredentialManagerProvider());
        Register(() => new Backends.LinuxSecretServiceProvider());
        Register(() => new Backends.MacOSKeychainProvider());
    }
}
