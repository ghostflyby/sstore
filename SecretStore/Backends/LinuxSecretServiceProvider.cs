using Tmds.DBus.Protocol;
using DBus.Services.Secrets;

namespace SecretStore.Backends;

public class LinuxSecretServiceProvider : ISecretStoreProvider
{
    private const string CollectionLabel = "sstore";
    private const string CollectionAlias = "sstore";

    public string Name => "Linux-SecretService";

    public async ValueTask<bool> IsAvailableAsync()
    {
        if (!OperatingSystem.IsLinux()) return false;
        try
        {
            using var conn = new DBusConnection(DBusAddress.Session!);
            await conn.ConnectAsync();
            var services = await conn.ListServicesAsync();
            return services.Contains("org.freedesktop.secrets");
        }
        catch { return false; }
    }

    private SecretService? svc;
    private Collection? collection;
    private readonly SemaphoreSlim initLock = new(1, 1);

    private async Task EnsureInitializedAsync()
    {
        if (svc is not null) return;

        await initLock.WaitAsync();
        try
        {
            if (svc is not null) return;

            svc = await SecretService.ConnectAsync(EncryptionType.Dh);

            try
            {
                collection = await svc.GetCollectionByAliasAsync(CollectionAlias);
            }
            catch
            {
                collection = await svc.CreateCollectionAsync(
                    CollectionLabel, CollectionAlias);
            }
        }
        finally { initLock.Release(); }
    }

    public async Task StoreAsync(string entryName, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        ArgumentNullException.ThrowIfNull(data);
        await EnsureInitializedAsync();

        await collection!.CreateItemAsync(
            $"sstore: {entryName}",
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName },
            data,
            "application/octet-stream",
            replace: true);
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await collection!.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        if (items.Count() == 0) return null;

        return await items[0].GetSecretAsync();
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await collection!.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        if (items.Count() == 0) return false;

        await items[0].DeleteAsync();
        return true;
    }

    public async Task<bool> ContainsAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await collection!.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        return items.Count() > 0;
    }
}
