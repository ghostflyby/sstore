using Tmds.DBus.Protocol;

namespace SecretStore.Backends;

/// <summary>
/// Linux Secret Service backend via D-Bus (<c>org.freedesktop.secrets</c>).
/// Uses Tmds.DBus.Protocol with generated proxies (Tmds.DBus.Generator).
/// </summary>
public class LinuxSecretServiceProvider : ISecretStoreProvider
{
    private const string BusName = "org.freedesktop.secrets";
    private static readonly ObjectPath ServicePath = new("/org/freedesktop/secrets");

    public string Name => "Linux-DBus";
    public bool IsAvailable => OperatingSystem.IsLinux();

    private DBusConnection? connection;
    private Service? service;
    private ObjectPath session;
    private readonly SemaphoreSlim initLock = new(1, 1);

    private async Task EnsureInitializedAsync()
    {
        if (service is not null)
            return;

        await initLock.WaitAsync();
        try
        {
            if (service is not null)
                return;

            connection = DBusConnection.Session;
            service = new Service(connection, BusName, ServicePath.ToString());
            var (result, _) = await service.OpenSessionAsync(
                "plain", VariantValue.Array(Array.Empty<byte>()));
            session = result;
        }
        finally
        {
            initLock.Release();
        }
    }

    public async Task StoreAsync(string entryName, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        ArgumentNullException.ThrowIfNull(data);
        await EnsureInitializedAsync();

        var collectionPath = await GetOrCreateDefaultCollectionAsync();
        var collection = new Collection(connection!, BusName, collectionPath.ToString());

        var properties = new Dictionary<string, VariantValue>
        {
            ["org.freedesktop.Secret.Item.Label"] = $"sstore: {entryName}",
            ["org.freedesktop.Secret.Item.Attributes"] = new Dict<string, VariantValue>
            {
                ["service"] = "sstore",
                ["entry"] = entryName
            }
        };

        // D-Bus struct (oayays): (ObjectPath session, byte[] value, byte[] parameters, string content_type)
        var secret = (_session: session, data, Array.Empty<byte>(), "application/octet-stream");
        await collection.CreateItemAsync(properties, secret, replace: true);
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await SearchItemsInternalAsync(entryName);
        if (items.Length == 0)
            return null;

        var item = new Item(connection!, BusName, items[0].ToString());
        var (_, value, _, _) = await item.GetSecretAsync(session);
        return value;
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await SearchItemsInternalAsync(entryName);
        if (items.Length == 0)
            return false;

        var item = new Item(connection!, BusName, items[0].ToString());
        await item.DeleteAsync();
        return true;
    }

    public async Task<bool> ContainsAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await SearchItemsInternalAsync(entryName);
        return items.Length > 0;
    }

    private async Task<ObjectPath[]> SearchItemsInternalAsync(string entryName)
    {
        var attributes = new Dictionary<string, string>
        {
            ["service"] = "sstore",
            ["entry"] = entryName
        };

        var (items, _) = await service!.SearchItemsAsync(attributes);
        return items;
    }

    private async Task<ObjectPath> GetOrCreateDefaultCollectionAsync()
    {
        var collectionPath = await service!.ReadAliasAsync("default");
        if (collectionPath.ToString() != "/")
            return collectionPath;

        var properties = new Dictionary<string, VariantValue>
        {
            ["org.freedesktop.Secret.Collection.Label"] = "sstore"
        };

        var (newCollection, _) = await service.CreateCollectionAsync(properties, "default");
        return newCollection;
    }
}
