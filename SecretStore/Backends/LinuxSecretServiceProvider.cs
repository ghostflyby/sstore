using System.Numerics;
using System.Security.Cryptography;
using Tmds.DBus.Protocol;

namespace SecretStore.Backends;

public class LinuxSecretServiceProvider : ISecretStoreProvider
{
    private const string BusName = "org.freedesktop.secrets";
    private static readonly ObjectPath ServicePath = new("/org/freedesktop/secrets");

    private static readonly byte[] OakleyGroup2Prime = Convert.FromHexString(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
        "FFFFFFFFFFFFFFFF");

    public string Name => "Linux-DBus";

    public bool IsAvailable
    {
        get
        {
            if (!OperatingSystem.IsLinux()) return false;
            try
            {
                var address = DBusAddress.Session;
                if (address is null) return false;
                using var conn = new DBusConnection(address);
                conn.ConnectAsync().GetAwaiter().GetResult();
                var services = conn.ListServicesAsync().GetAwaiter().GetResult();
                return services.Contains(BusName);
            }
            catch { return false; }
        }
    }

    private DBusConnection? connection;
    private Service? service;
    private byte[]? aesKey;
    private ObjectPath session;
    private ObjectPath collectionPath;
    private readonly SemaphoreSlim initLock = new(1, 1);

    private async Task EnsureInitializedAsync()
    {
        if (service is not null) return;

        await initLock.WaitAsync();
        try
        {
            if (service is not null) return;

            var address = DBusAddress.Session!;
            connection = new DBusConnection(address);
            await connection.ConnectAsync();
            service = new Service(connection, BusName, ServicePath.ToString());

            // DH key exchange
            var p = new BigInteger(OakleyGroup2Prime, isUnsigned: true, isBigEndian: true);
            var g = new BigInteger(2);

            Span<byte> privSpan = stackalloc byte[128];
            RandomNumberGenerator.Fill(privSpan);
            privSpan[127] &= 0x7F;
            var x = new BigInteger(privSpan, isUnsigned: true, isBigEndian: true);
            if (x >= p - 1) x %= (p - 1);
            if (x == 0) x = 1;

            var y = BigInteger.ModPow(g, x, p);
            var clientKey = EncodeBigEndianFixed(y, 128);

            var (outputVar, sesPath) = await service.OpenSessionAsync(
                "dh-ietf1024-sha256-aes128-cbc-pkcs7",
                VariantValue.Array(clientKey));
            session = sesPath;

            var serverKey = outputVar.GetArray<byte>();
            var serverY = new BigInteger(serverKey, isUnsigned: true, isBigEndian: true);
            var shared = BigInteger.ModPow(serverY, x, p);

            var sharedBytes = EncodeBigEndianFixed(shared, 128);
            aesKey = SHA256.HashData(sharedBytes).AsSpan(0, 16).ToArray();

            // Get or create the default collection (gnome-keyring only supports 'default')
            collectionPath = await GetOrCreateCollectionAsync();
        }
        finally { initLock.Release(); }
    }

    private async Task<ObjectPath> GetOrCreateCollectionAsync()
    {
        var aliasPath = await service!.ReadAliasAsync("default");

        // If alias doesn't exist, create collection
        if (aliasPath.ToString() == "/")
        {
            var properties = new Dictionary<string, VariantValue>
            {
                ["org.freedesktop.Secret.Collection.Label"] = "sstore"
            };
            var (collPath, promptPath) = await service.CreateCollectionAsync(
                properties, "default");
            if (collPath.ToString() != "/")
                return collPath;

            // Collection creation requires a prompt — try to unlock existing default
            throw new InvalidOperationException(
                "Cannot create default collection: keyring locked. Unlock the keyring first.");
        }

        // Default collection exists — unlock it if needed
        var (unlocked, _) = await service.UnlockAsync(new[] { aliasPath });
        if (unlocked.Length > 0)
            return unlocked[0];

        // Already unlocked (or Unlock returned the path)
        return aliasPath;
    }

    public async Task StoreAsync(string entryName, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        ArgumentNullException.ThrowIfNull(data);
        await EnsureInitializedAsync();

        var collection = new Collection(connection!, BusName, collectionPath.ToString());

        var iv = RandomNumberGenerator.GetBytes(16);
        var encrypted = AesEncrypt(data, aesKey!, iv);

        var properties = new Dictionary<string, VariantValue>
        {
            ["org.freedesktop.Secret.Item.Label"] = $"sstore: {entryName}",
            ["org.freedesktop.Secret.Item.Attributes"] = new Dict<string, VariantValue>
            {
                ["service"] = "sstore",
                ["entry"] = entryName
            }
        };

        var secret = (session, iv, encrypted, "application/octet-stream");
        await collection.CreateItemAsync(properties, secret, replace: true);
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await SearchItemsInternalAsync(entryName);
        if (items.Length == 0) return null;

        var item = new Item(connection!, BusName, items[0].ToString());
        var (_, iv, encrypted, _) = await item.GetSecretAsync(session);
        return AesDecrypt(encrypted, aesKey!, iv);
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        ArgumentNullException.ThrowIfNull(entryName);
        await EnsureInitializedAsync();

        var items = await SearchItemsInternalAsync(entryName);
        if (items.Length == 0) return false;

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
        var (unlocked, _) = await service!.SearchItemsAsync(attributes);
        return unlocked;
    }

    private static byte[] AesEncrypt(byte[] plaintext, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        aes.Key = key; aes.IV = iv;
        aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
        using var ms = new MemoryStream();
        using var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write);
        cs.Write(plaintext); cs.FlushFinalBlock();
        return ms.ToArray();
    }

    private static byte[] AesDecrypt(byte[] ciphertext, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        aes.Key = key; aes.IV = iv;
        aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
        using var ms = new MemoryStream(ciphertext);
        using var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read);
        using var result = new MemoryStream();
        cs.CopyTo(result);
        return result.ToArray();
    }

    private static byte[] EncodeBigEndianFixed(BigInteger value, int length)
    {
        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length == length) return raw;
        if (raw.Length < length)
        {
            var padded = new byte[length];
            Array.Copy(raw, 0, padded, length - raw.Length, raw.Length);
            return padded;
        }
        return raw[^length..];
    }
}
