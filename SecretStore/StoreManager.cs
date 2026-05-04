using System.Security.Cryptography;

namespace SecretStore;

/// <summary>Coordinates vault-backed encrypted store lifecycle and CRUD.</summary>
public class StoreManager
{
    private static readonly string StoreDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".sstore");

    private static readonly string StoreFile = Path.Combine(StoreDir, "store.enc");
    private const string MasterKeyName = "sstore-master-key";

    private readonly ISecretStoreProvider _vault;
    private readonly EncryptedJsonStore _store;
    private byte[]? _masterKey;

    public StoreManager(ISecretStoreProvider vault)
    {
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        _store = new EncryptedJsonStore(StoreFile);
    }

    public ISecretStoreProvider Vault => _vault;
    public string StorePath => StoreFile;
    public bool IsReady => _masterKey is { Length: 32 };

    public async Task<bool> IsInitializedAsync() =>
        await _vault.ContainsAsync(MasterKeyName);

    /// <summary>Initialize a brand-new store: generate master key, vault it, create empty encrypted file.</summary>
    public async Task InitializeAsync()
    {
        if (await IsInitializedAsync())
            throw new InvalidOperationException("Store is already initialized.");

        var key = RandomNumberGenerator.GetBytes(32);
        await _vault.StoreAsync(MasterKeyName, key);
        _masterKey = key;

        // Write empty store
        await _store.SaveAsync(_masterKey);
    }

    /// <summary>Open an existing store by retrieving the master key from the vault.</summary>
    public async Task OpenAsync()
    {
        _masterKey = await _vault.RetrieveAsync(MasterKeyName)
                     ?? throw new InvalidOperationException(
                         "Store is not initialized. Run 'sstore init' first.");

        if (_store.Exists)
            await _store.LoadAsync(_masterKey);
    }

    public async Task<string?> GetAsync(string key)
    {
        await EnsureOpenAsync();
        return _store.Get(key);
    }

    public async Task SetAsync(string key, string value)
    {
        await EnsureOpenAsync();
        _store.Set(key, value);
        await _store.SaveAsync(_masterKey!);
    }

    public async Task<bool> DeleteAsync(string key)
    {
        await EnsureOpenAsync();
        var removed = _store.Delete(key);
        if (removed) await _store.SaveAsync(_masterKey!);
        return removed;
    }

    public async Task<IReadOnlyCollection<string>> ListKeysAsync()
    {
        await EnsureOpenAsync();
        return _store.ListKeys();
    }

    public async Task<int> CountAsync()
    {
        await EnsureOpenAsync();
        return _store.Count;
    }

    private async Task EnsureOpenAsync()
    {
        if (_masterKey is null) await OpenAsync();
    }
}
