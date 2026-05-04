namespace SecretStore.Tests.Fakes;

/// <summary>
/// In-memory implementation of <see cref="ISecretStoreProvider"/> for unit testing.
/// No OS-level vault interaction — entries live in a Dictionary.
/// </summary>
public class InMemoryVaultProvider : ISecretStoreProvider
{
    private readonly Dictionary<string, byte[]> _store = new(StringComparer.Ordinal);

    public string Name => "InMemory";
    public bool IsAvailable => true;

    public Task StoreAsync(string entryName, byte[] data)
    {
        _store[entryName] = data;
        return Task.CompletedTask;
    }

    public Task<byte[]?> RetrieveAsync(string entryName) =>
        Task.FromResult(_store.TryGetValue(entryName, out var data) ? data : null);

    public Task<bool> DeleteAsync(string entryName) =>
        Task.FromResult(_store.Remove(entryName));

    public Task<bool> ContainsAsync(string entryName) =>
        Task.FromResult(_store.ContainsKey(entryName));
}
