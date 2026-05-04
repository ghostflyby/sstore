namespace SecretStore.Tests.Fakes;

/// <summary>
/// In-memory implementation of <see cref="ISecretStoreProvider"/> for unit testing.
/// No OS-level vault interaction — entries live in a Dictionary.
/// </summary>
public class InMemoryVaultProvider : ISecretStoreProvider
{
    private readonly Dictionary<string, byte[]> store = new(StringComparer.Ordinal);

    public string Name => "InMemory";
    public ValueTask<bool> IsAvailableAsync() => ValueTask.FromResult(true);

    public Task StoreAsync(string entryName, byte[] data)
    {
        store[entryName] = data;
        return Task.CompletedTask;
    }

    public Task<byte[]?> RetrieveAsync(string entryName) =>
        Task.FromResult(store.GetValueOrDefault(entryName));

    public Task<bool> DeleteAsync(string entryName) =>
        Task.FromResult(store.Remove(entryName));

    public Task<bool> ContainsAsync(string entryName) =>
        Task.FromResult(store.ContainsKey(entryName));
}
