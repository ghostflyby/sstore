namespace SecretStore;

/// <summary>Registry for platform vault providers.</summary>
public static class BackendFactory
{
    private static readonly List<Func<ISecretStoreProvider>> _factories = [];
    private static bool _builtInRegistered;

    /// <summary>Register a provider factory. Providers are checked in registration order.</summary>
    public static void Register(Func<ISecretStoreProvider> factory) =>
        _factories.Add(factory);

    /// <summary>Create the first available provider, or null if none apply.</summary>
    public static ISecretStoreProvider? CreateBestAvailable()
    {
        // Lazy-register built-in providers on first call.
        // The macOS provider registers itself via its Registration class.
        RegisterBuiltIn();

        foreach (var factory in _factories)
        {
            var provider = factory();
            if (provider.IsAvailable)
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
        Register(() => new Backends.LinuxKWalletProvider());
    }
}
