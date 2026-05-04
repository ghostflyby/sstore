using Tmds.DBus.Protocol;
using DBus.Services.Secrets;

namespace SecretStore.Backends;

public class LinuxSecretServiceProvider : ISecretStoreProvider
{
    private readonly SecretService svc;
    private readonly Collection collection;

    private LinuxSecretServiceProvider(SecretService svc, Collection collection)
    {
        this.svc = svc;
        this.collection = collection;
    }

    public static async Task<ISecretStoreProvider> CreateAsync()
    {
        var svc = await SecretService.ConnectAsync(EncryptionType.Dh);
        var collection = await svc.GetDefaultCollectionAsync()
            ?? throw new InvalidOperationException(
                "No default collection available. Unlock the keyring first.");
        return new LinuxSecretServiceProvider(svc, collection);
    }

    public string Name => "Linux-SecretService";

    public async ValueTask<bool> IsAvailableAsync()
    {
        if (!OperatingSystem.IsLinux()) return false;
        try
        {
            if(DBusAddress.Session is null) return false;
            using var conn = new DBusConnection(DBusAddress.Session);
            await conn.ConnectAsync();
            var services = await conn.ListServicesAsync();
            return services.Contains("org.freedesktop.secrets");
        }
        catch { return false; }
    }

    public async Task StoreAsync(string entryName, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        ArgumentNullException.ThrowIfNull(data);
        await collection.CreateItemAsync(
            $"sstore: {entryName}",
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName },
            data, "application/octet-stream", replace: true);
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        var items = await collection.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        if (items.Length == 0) return null;
        return await items[0].GetSecretAsync();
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

    public async Task<bool> ContainsAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        var items = await collection.SearchItemsAsync(
            new Dictionary<string, string> { ["service"] = "sstore", ["entry"] = entryName });
        return items.Length != 0;
    }
}
