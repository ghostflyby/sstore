using DBus.Services.Secrets;

namespace SecretStore.Backends;

internal class LinuxSecretServiceProvider : ISecretStoreProvider
{
    private readonly Collection collection;
    private readonly SecretService svc;

    private LinuxSecretServiceProvider(SecretService svc, Collection collection)
    {
        this.svc = svc;
        this.collection = collection;
    }

    public static async ValueTask<ISecretStoreProvider> CreateAsync()
    {
        var svc = await SecretService.ConnectAsync(EncryptionType.Dh);

        // Try the default collection first; create one if it doesn't exist.
        // This enables headless / CI environments without a pre-existing
        // unlocked keyring (e.g. gnome-keyring-daemon started manually).
        var collection = await svc.GetDefaultCollectionAsync()
                         ?? await svc.CreateCollectionAsync("login", "default");

        if (collection is null)
            throw new InvalidOperationException(
                "No default collection available. Unlock the keyring first.");

        return new LinuxSecretServiceProvider(svc, collection);
    }

    public string Name => "Linux-SecretService";

    public async Task StoreAsync(string entryName, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        ArgumentNullException.ThrowIfNull(data);
        await collection.CreateItemAsync(
            $"sstore: {entryName}",
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName },
            data, "application/octet-stream", true);
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        var items = await collection.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        if (items.Length == 0) return null;
        try
        {
            return await items[0].GetSecretAsync();
        }
        catch (Exception ex) when (IsAuthenticationFailure(ex))
        {
            throw new SecretStoreAuthenticationException(
                "Secret Service authentication was canceled or is unavailable.", ex);
        }
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        var items = await collection.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        if (items.Length == 0) return false;
        await items[0].DeleteAsync();
        return true;
    }

    public async Task<VaultEntryMetadata> GetMetadataAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        var items = await collection.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        return items.Length == 0 ? VaultEntryMetadata.Missing : VaultEntryMetadata.UserVerified;
    }

    public async Task<bool> ContainsAsync(string entryName) =>
        (await GetMetadataAsync(entryName)).Exists;

    private static bool IsAuthenticationFailure(Exception exception)
    {
        var message = exception.ToString();
        return message.Contains("dismiss", StringComparison.OrdinalIgnoreCase)
               || message.Contains("cancel", StringComparison.OrdinalIgnoreCase)
               || message.Contains("denied", StringComparison.OrdinalIgnoreCase)
               || message.Contains("locked", StringComparison.OrdinalIgnoreCase)
               || message.Contains("prompt", StringComparison.OrdinalIgnoreCase);
    }
}
