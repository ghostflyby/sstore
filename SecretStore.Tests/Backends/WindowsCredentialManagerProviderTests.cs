using SecretStore.Backends;

namespace SecretStore.Tests.Backends;

[TestClass]
public class WindowsCredentialManagerProviderTests : IAsyncDisposable
{
    private WindowsCredentialManagerProvider? provider;
    private readonly List<string> entries = [];

    public async ValueTask DisposeAsync()
    {
        if (provider is null) return;
        foreach (var entry in entries)
        {
            try { await provider.DeleteAsync(entry); }
            catch { /* best-effort cleanup */ }
        }
    }

    private async ValueTask<WindowsCredentialManagerProvider> GetProviderAsync()
    {
        return provider ??= (WindowsCredentialManagerProvider)await WindowsCredentialManagerProvider.CreateAsync();
    }

    private async Task SkipIfUnavailableAsync()
    {
        var p = await GetProviderAsync();
        if (!await p.IsAvailableAsync())
            Assert.Inconclusive($"Backend '{p.Name}' is not available on this platform");
    }

    private static string NewEntry() => $"sstore_test_{Guid.NewGuid():n}";
    private void Track(string entry) => entries.Add(entry);

    [TestMethod]
    public async Task IsAvailable_on_windows()
        => await SkipIfUnavailableAsync();

    [TestMethod]
    public async Task Store_and_retrieve_roundtrip()
    {
        await SkipIfUnavailableAsync();
        var p = await GetProviderAsync();
        var entry = NewEntry(); Track(entry);
        var data = "credential manager test data \0 binary"u8.ToArray();
        await p.StoreAsync(entry, data);
        var result = await p.RetrieveAsync(entry);
        Assert.IsNotNull(result);
        CollectionAssert.AreEqual(data, result);
    }

    [TestMethod]
    public async Task Retrieve_non_existent_returns_null()
    {
        await SkipIfUnavailableAsync();
        var p = await GetProviderAsync();
        var result = await p.RetrieveAsync($"nonexistent_{Guid.NewGuid():n}");
        Assert.IsNull(result);
    }

    [TestMethod]
    public async Task Contains_returns_true_for_stored_entry()
    {
        await SkipIfUnavailableAsync();
        var p = await GetProviderAsync();
        var entry = NewEntry(); Track(entry);
        await p.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await p.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Delete_removes_entry()
    {
        await SkipIfUnavailableAsync();
        var p = await GetProviderAsync();
        var entry = NewEntry(); Track(entry);
        await p.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await p.DeleteAsync(entry));
        Assert.IsFalse(await p.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Overwrite_existing_entry()
    {
        await SkipIfUnavailableAsync();
        var p = await GetProviderAsync();
        var entry = NewEntry(); Track(entry);
        await p.StoreAsync(entry, "first"u8.ToArray());
        await p.StoreAsync(entry, "second"u8.ToArray());
        var result = await p.RetrieveAsync(entry);
        Assert.IsNotNull(result);
        CollectionAssert.AreEqual("second"u8.ToArray(), result);
    }
}
