using System.Security.Cryptography;

namespace SecretStore;

/// <summary>Coordinates vault-backed encrypted store lifecycle and CRUD.</summary>
public class StoreManager(ISecretStoreProvider vault)
{
    private const string LegacyMasterKeyName = "sstore-master-key";
    private const string MasterKeyName = "sstore-master-key-v2";

    private const string UnverifiedMasterKeyMessage =
        "The sstore master key was created without user verification. " +
        "Reinitialize the store by deleting the existing vault entry and running 'sstore init' again.";

    private static readonly string StoreDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "sstore");

    private readonly EncryptedJsonStore store = new(StorePath);
    private byte[]? masterKey;

    public ISecretStoreProvider Vault { get; } = vault ?? throw new ArgumentNullException(nameof(vault));

    public static string StorePath { get; } = Path.Combine(StoreDir, "store.enc");

    public bool IsReady => masterKey is { Length: 32 };

    public async Task<bool> IsInitializedAsync()
    {
        var metadata = await Vault.GetMetadataAsync(MasterKeyName);
        if (metadata.Exists) return true;

        var legacyMetadata = await Vault.GetMetadataAsync(LegacyMasterKeyName);
        return legacyMetadata.Exists;
    }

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
        var metadata = await Vault.GetMetadataAsync(MasterKeyName);
        if (!metadata.Exists)
        {
            var legacyMetadata = await Vault.GetMetadataAsync(LegacyMasterKeyName);
            if (legacyMetadata.Exists)
                throw new UnverifiedVaultEntryException(UnverifiedMasterKeyMessage);

            throw new InvalidOperationException(
                "Store is not initialized. Run 'sstore init' first.");
        }

        if (!metadata.RequiresUserVerification)
            throw new UnverifiedVaultEntryException(UnverifiedMasterKeyMessage);

        masterKey = await Vault.RetrieveAsync(MasterKeyName)
                    ?? throw new InvalidOperationException(
                        "Store is not initialized. Run 'sstore init' first.");

        if (masterKey.Length != 32)
            throw new InvalidOperationException("Vault master key is invalid. Reinitialize the store.");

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
