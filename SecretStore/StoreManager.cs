using System.Security.Cryptography;
using System.Text.Json;

namespace SecretStore;

/// <summary>Coordinates vault-backed encrypted store lifecycle and CRUD.</summary>
public class StoreManager(ISecretStoreProvider vault, JsonSerializerOptions? jsonOptions = null)
{
    private static readonly string StoreDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".sstore");

    private const string MasterKeyName = "sstore-master-key";

    private readonly EncryptedJsonStore store = new(StorePath, jsonOptions);
    private byte[]? masterKey;

    public ISecretStoreProvider Vault { get; } = vault ?? throw new ArgumentNullException(nameof(vault));

    public static string StorePath { get; } = Path.Combine(StoreDir, "store.enc");

    public bool IsReady => masterKey is { Length: 32 };

    public async Task<bool> IsInitializedAsync() =>
        await Vault.ContainsAsync(MasterKeyName);

    /// <summary>Initialize a brand-new store: generate master key, vault it, create empty encrypted file.</summary>
    public async Task InitializeAsync()
    {
        if (await IsInitializedAsync())
            throw new InvalidOperationException("Store is already initialized.");

        var key = RandomNumberGenerator.GetBytes(32);
        await Vault.StoreAsync(MasterKeyName, key);
        masterKey = key;

        // Write empty store
        await store.SaveAsync(masterKey);
    }

    /// <summary>Open an existing store by retrieving the master key from the vault.</summary>
    public async Task OpenAsync()
    {
        masterKey = await Vault.RetrieveAsync(MasterKeyName)
                    ?? throw new InvalidOperationException(
                        "Store is not initialized. Run 'sstore init' first.");

        if (store.Exists)
            await store.LoadAsync(masterKey);
    }

    public async Task<string?> GetAsync(string key)
    {
        await EnsureOpenAsync();
        return store.Get(key);
    }

    public async Task SetAsync(string key, string value)
    {
        await EnsureOpenAsync();
        store.Set(key, value);
        if (masterKey != null) await store.SaveAsync(masterKey);
    }

    public async Task<bool> DeleteAsync(string key)
    {
        await EnsureOpenAsync();
        var removed = store.Delete(key);
        if (!removed) return removed;
        if (masterKey is not null) await store.SaveAsync(masterKey);
        return removed;
    }

    public async Task<IReadOnlyCollection<string>> ListKeysAsync()
    {
        await EnsureOpenAsync();
        return store.ListKeys();
    }

    public async Task<int> CountAsync()
    {
        await EnsureOpenAsync();
        return store.Count;
    }

    private async Task EnsureOpenAsync()
    {
        if (masterKey is null) await OpenAsync();
    }
}
