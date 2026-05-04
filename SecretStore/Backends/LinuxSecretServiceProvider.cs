using Tmds.DBus;

namespace SecretStore.Backends;

// ── D-Bus interfaces for org.freedesktop.secrets ────────────────────────

[DBusInterface("org.freedesktop.Secret.Service")]
internal interface ISecretService : IDBusObject
{
    Task<(ObjectPath Result, object Output)> OpenSessionAsync(string algorithm, object input);
    Task<ObjectPath> ReadAliasAsync(string name);
    Task<(ObjectPath[] Items, ObjectPath Prompt)> SearchItemsAsync(IDictionary<string, string> attributes);
    Task<(ObjectPath Collection, ObjectPath Prompt)> CreateCollectionAsync(IDictionary<string, object> properties, string alias);
}

[DBusInterface("org.freedesktop.Secret.Collection")]
internal interface ISecretCollection : IDBusObject
{
    Task<(ObjectPath Item, ObjectPath Prompt)> CreateItemAsync(
        IDictionary<string, object> properties,
        (ObjectPath Session, byte[] Value, string ContentType, byte[] Parameters) secret,
        bool replace);
    Task<(ObjectPath[] Items, ObjectPath Prompt)> SearchItemsAsync(IDictionary<string, string> attributes);
    Task<ObjectPath> DeleteAsync();
}

[DBusInterface("org.freedesktop.Secret.Item")]
internal interface ISecretItem : IDBusObject
{
    Task<(ObjectPath Session, byte[] Value, string ContentType, byte[] Parameters)> GetSecretAsync(ObjectPath session);
    Task<ObjectPath> DeleteAsync();
}

// ── Provider ────────────────────────────────────────────────────────────

/// <summary>
/// Linux Secret Service backend via D-Bus (<c>org.freedesktop.secrets</c>).
/// Uses Tmds.DBus for direct D-Bus access instead of the secret-tool CLI.
/// Supports GNOME Keyring / libsecret and any service implementing the
/// freedesktop.org Secret Service specification.
/// </summary>
public class LinuxSecretServiceProvider : ISecretStoreProvider
{
    private const string BusName = "org.freedesktop.secrets";
    private static readonly ObjectPath ServicePath = new("/org/freedesktop/secrets");

    public string Name => "Linux-DBus";
    public bool IsAvailable => OperatingSystem.IsLinux();

    private Connection? _connection;
    private ISecretService? _service;
    private ObjectPath? _session;
    private readonly SemaphoreSlim _initLock = new(1, 1);

    private async Task EnsureInitializedAsync()
    {
        if (_service is not null)
            return;

        await _initLock.WaitAsync();
        try
        {
            if (_service is not null)
                return;

            var address = Address.Session
                ?? throw new InvalidOperationException(
                    "D-Bus session bus address not found. Is DBUS_SESSION_BUS_ADDRESS set?");

            _connection = new Connection(address);
            await _connection.ConnectAsync();

            _service = _connection.CreateProxy<ISecretService>(BusName, ServicePath);
            var (result, _) = await _service.OpenSessionAsync("plain", "");
            _session = result;
        }
        finally
        {
            _initLock.Release();
        }
    }

    public async Task StoreAsync(string entryName, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        ArgumentNullException.ThrowIfNull(data);

        await EnsureInitializedAsync();
        var collectionPath = await GetOrCreateDefaultCollectionAsync();
        var collection = _connection!.CreateProxy<ISecretCollection>(BusName, collectionPath);

        var properties = new Dictionary<string, object>
        {
            ["org.freedesktop.Secret.Item.Label"] = $"sstore: {entryName}",
            ["org.freedesktop.Secret.Item.Attributes"] = new Dictionary<string, string>
            {
                ["service"] = "sstore",
                ["entry"] = entryName
            }
        };

        var secret = (_session!.Value, data, "application/octet-stream", Array.Empty<byte>());
        await collection.CreateItemAsync(properties, secret, replace: true);
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);

        await EnsureInitializedAsync();
        var items = await SearchItemsInternalAsync(entryName);
        if (items.Length == 0)
            return null;

        var item = _connection!.CreateProxy<ISecretItem>(BusName, items[0]);
        var secret = await item.GetSecretAsync(_session!.Value);
        return secret.Value;
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);

        await EnsureInitializedAsync();
        var items = await SearchItemsInternalAsync(entryName);
        if (items.Length == 0)
            return false;

        var item = _connection!.CreateProxy<ISecretItem>(BusName, items[0]);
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

        var (items, _) = await _service!.SearchItemsAsync(attributes);
        return items;
    }

    private async Task<ObjectPath> GetOrCreateDefaultCollectionAsync()
    {
        var collectionPath = await _service!.ReadAliasAsync("default");
        if (collectionPath != ObjectPath.Root)
            return collectionPath;

        var properties = new Dictionary<string, object>
        {
            ["org.freedesktop.Secret.Collection.Label"] = "sstore"
        };

        var (newCollection, _) = await _service.CreateCollectionAsync(properties, "default");
        return newCollection;
    }
}
