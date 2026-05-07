namespace SecretStore.Tests.Backends;

[TestClass]
public class SecretStoreProviderTests : IAsyncDisposable
{
    private ISecretStoreProvider? provider;
    private readonly List<string> entries = [];

    public async ValueTask DisposeAsync()
    {
        if (provider is null) return;
        foreach (var entry in entries)
            try
            {
                await provider.DeleteAsync(entry);
            }
            catch
            {
                /* best-effort cleanup */
            }
    }

    private async ValueTask<ISecretStoreProvider> GetProviderAsync()
    {
        return provider ??= await BackendFactory.CreateBestAvailableAsync();
    }

    private static string NewEntry()
    {
        return $"sstore_test_{Guid.NewGuid():n}";
    }

    private void Track(string entry)
    {
        entries.Add(entry);
    }


    [TestMethod]
    public async Task Store_and_retrieve_roundtrip()
    {
        var p = await GetProviderAsync();
        var entry = NewEntry();
        Track(entry);
        var data = "keychain test data \0 binary"u8.ToArray();
        await p.StoreAsync(entry, data);
        var result = await p.RetrieveAsync(entry);
        Assert.IsNotNull(result);
        CollectionAssert.AreEqual(data, result);
    }

    [TestMethod]
    public async Task Retrieve_non_existent_returns_null()
    {
        var p = await GetProviderAsync();
        var result = await p.RetrieveAsync($"nonexistent_{Guid.NewGuid():n}");
        Assert.IsNull(result);
    }

    [TestMethod]
    public async Task Contains_returns_true_for_stored_entry()
    {
        var p = await GetProviderAsync();
        var entry = NewEntry();
        Track(entry);
        await p.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await p.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Delete_removes_entry()
    {
        var p = await GetProviderAsync();
        var entry = NewEntry();
        Track(entry);
        await p.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await p.DeleteAsync(entry));
        Assert.IsFalse(await p.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Overwrite_existing_entry()
    {
        var p = await GetProviderAsync();
        var entry = NewEntry();
        Track(entry);
        await p.StoreAsync(entry, "first"u8.ToArray());
        await p.StoreAsync(entry, "second"u8.ToArray());
        var result = await p.RetrieveAsync(entry);
        Assert.IsNotNull(result);
        CollectionAssert.AreEqual("second"u8.ToArray(), result);
    }
}