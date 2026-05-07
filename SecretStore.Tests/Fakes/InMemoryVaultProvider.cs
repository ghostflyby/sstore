namespace SecretStore.Tests.Fakes;

/// <summary>
/// In-memory implementation of <see cref="ISecretStoreProvider"/> for unit testing.
/// No OS-level vault interaction — entries live in a Dictionary.
/// </summary>
public class InMemoryVaultProvider : ISecretStoreProvider
{
    private readonly Dictionary<string, byte[]> store = new(StringComparer.Ordinal);
    private readonly Dictionary<string, bool> userVerified = new(StringComparer.Ordinal);

    public string Name => "InMemory";

    public int MetadataCalls { get; private set; }
    public int RetrieveCalls { get; private set; }
    public int AuthenticationPrompts { get; private set; }
    public SecretStoreAuthenticationException? NextAuthenticationFailure { get; set; }

    public void ResetCallCounts()
    {
        MetadataCalls = 0;
        RetrieveCalls = 0;
        AuthenticationPrompts = 0;
    }

    public Task StoreUnverifiedAsync(string entryName, byte[] data)
    {
        store[entryName] = data;
        userVerified[entryName] = false;
        return Task.CompletedTask;
    }

    public Task StoreAsync(string entryName, byte[] data)
    {
        store[entryName] = data;
        userVerified[entryName] = true;
        return Task.CompletedTask;
    }

    public Task<byte[]?> RetrieveAsync(string entryName)
    {
        RetrieveCalls++;
        if (!store.TryGetValue(entryName, out var data))
            return Task.FromResult<byte[]?>(null);

        AuthenticationPrompts++;
        if (NextAuthenticationFailure is null) return Task.FromResult<byte[]?>(data);
        var failure = NextAuthenticationFailure;
        NextAuthenticationFailure = null;
        throw failure;
    }

    public Task<bool> DeleteAsync(string entryName)
    {
        userVerified.Remove(entryName);
        return Task.FromResult(store.Remove(entryName));
    }

    public Task<VaultEntryMetadata> GetMetadataAsync(string entryName)
    {
        MetadataCalls++;
        if (!store.ContainsKey(entryName))
            return Task.FromResult(VaultEntryMetadata.Missing);

        return Task.FromResult(userVerified.GetValueOrDefault(entryName)
            ? VaultEntryMetadata.UserVerified
            : VaultEntryMetadata.Unverified);
    }

    public async Task<bool> ContainsAsync(string entryName)
    {
        return (await GetMetadataAsync(entryName)).Exists;
    }
}