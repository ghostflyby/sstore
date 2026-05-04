namespace SecretStore;

public static class BackendFactory
{
    public static async ValueTask<ISecretStoreProvider> CreateBestAvailableAsync()
    {
        return await Create<ISecretStoreProvider>();
    }
    private static ValueTask<ISecretStoreProvider> Create<TProvider>() where TProvider : ISecretStoreProvider
    {
        return TProvider.CreateAsync();
    }
}