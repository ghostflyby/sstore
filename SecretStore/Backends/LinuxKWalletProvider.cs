using System.Text;
using Tmds.DBus.Protocol;

namespace SecretStore.Backends;

/// <summary>
/// Linux KWallet backend via direct D-Bus access to <c>org.kde.KWallet</c> using
/// <c>Tmds.DBus.Protocol</c> with generated proxies (Tmds.DBus.Generator).
/// Supports both KDE 5 (kwalletd5) and KDE 6 (kwalletd6).
/// </summary>
public class LinuxKWalletProvider : ISecretStoreProvider
{
    private const string WalletName = "sstore";
    private const string Folder = "SecretStore";
    private const string KWalletObjectPath = "/modules/kwalletd5";

    private static readonly string[] KWalletServices =
        ["org.kde.kwalletd5", "org.kde.kwalletd6"];

    private static DBusConnection? _connection;
    private static readonly Lock Lock = new();

    public string Name => "Linux-KWallet";

    public bool IsAvailable
    {
        get
        {
            if (!OperatingSystem.IsLinux()) return false;
            try
            {
                var conn = GetConnection();
                var services = conn.ListServicesAsync().GetAwaiter().GetResult();
                if (KWalletServices.Any(svc => services.Contains(svc)))
                    return true;
            }
            catch
            {
                return false;
            }
            return false;
        }
    }

    private static DBusConnection GetConnection()
    {
        if (_connection != null) return _connection;
        lock (Lock)
        {
            _connection ??= DBusConnection.Session;
        }
        return _connection;
    }

    private static async Task<KWallet> GetWalletAsync()
    {
        var conn = GetConnection();
        var services = await conn.ListServicesAsync();
        foreach (var svc in KWalletServices)
        {
            if (services.Contains(svc))
                return new KWallet(conn, svc, KWalletObjectPath);
        }
        throw new InvalidOperationException("No KWallet D-Bus service is available. "
            + "Make sure KDE Wallet (kwalletd5 or kwalletd6) is running.");
    }

    private static async Task<int> OpenWalletAsync(KWallet wallet)
    {
        var handle = await wallet.OpenAsync(WalletName, 0, "sstore");
        if (handle < 0)
            throw new InvalidOperationException(
                $"Failed to open KWallet '{WalletName}': error {handle}");
        return handle;
    }

    public async Task StoreAsync(string entryName, byte[] data)
    {
        var wallet = await GetWalletAsync();
        var handle = await OpenWalletAsync(wallet);
        try
        {
            var value = Convert.ToBase64String(data);
            var result = await wallet.WritePasswordAsync(
                handle, Folder, entryName, value, "sstore");
            if (result != 0)
                throw new InvalidOperationException(
                    $"KWallet write failed with result: {result}");
        }
        finally
        {
            await wallet.CloseAsync(handle, false);
        }
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        KWallet wallet;
        int handle;
        try
        {
            wallet = await GetWalletAsync();
            handle = await OpenWalletAsync(wallet);
        }
        catch
        {
            return null;
        }

        try
        {
            var value = await wallet.ReadPasswordAsync(
                handle, Folder, entryName, "sstore");
            if (string.IsNullOrEmpty(value))
                return null;

            // Try base64 decode first (for binary data stored as base64)
            try { return Convert.FromBase64String(value); }
            catch { return Encoding.UTF8.GetBytes(value); }
        }
        catch
        {
            return null;
        }
        finally
        {
            try { await wallet.CloseAsync(handle, false); }
            catch { /* ignore close errors */ }
        }
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        try
        {
            var wallet = await GetWalletAsync();
            var handle = await OpenWalletAsync(wallet);
            try
            {
                var result = await wallet.RemoveEntryAsync(
                    handle, Folder, entryName, "sstore");
                return result == 0;
            }
            finally
            {
                await wallet.CloseAsync(handle, false);
            }
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> ContainsAsync(string entryName) =>
        await RetrieveAsync(entryName) is not null;
}
