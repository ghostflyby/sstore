using SecretStore.Backends;

namespace SecretStore.Tests.Backends;

[TestClass]
public class LinuxSecretServiceProviderTests : IAsyncDisposable
{
    private readonly LinuxSecretServiceProvider provider = new();
    private readonly List<string> entries = [];

    public async ValueTask DisposeAsync()
    {
        foreach (var entry in entries)
        {
            try { await provider.DeleteAsync(entry); }
            catch { /* best-effort cleanup */ }
        }
    }

    private async Task SkipIfUnavailableAsync()
    {
        if (!await provider.IsAvailableAsync())
            Assert.Inconclusive($"Backend '{provider.Name}' is not available on this platform");
    }

    private static string NewEntry() => $"sstore_test_{Guid.NewGuid():n}";
    private void Track(string entry) => entries.Add(entry);

    [TestMethod]
    public async Task IsAvailable_on_linux_with_secret_service()
        => await SkipIfUnavailableAsync();

    [TestMethod]
    public async Task Store_and_retrieve_roundtrip()
    {
        await SkipIfUnavailableAsync();
        var entry = NewEntry(); Track(entry);
        var data = "secret service test data \0 binary"u8.ToArray();
        await provider.StoreAsync(entry, data);
        var result = await provider.RetrieveAsync(entry);
        Assert.IsNotNull(result);
        CollectionAssert.AreEqual(data, result);
    }

    [TestMethod]
    public async Task Retrieve_non_existent_returns_null()
    {
        await SkipIfUnavailableAsync();
        var result = await provider.RetrieveAsync($"nonexistent_{Guid.NewGuid():n}");
        Assert.IsNull(result);
    }

    [TestMethod]
    public async Task Contains_returns_true_for_stored_entry()
    {
        await SkipIfUnavailableAsync();
        var entry = NewEntry(); Track(entry);
        await provider.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await provider.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Delete_removes_entry()
    {
        await SkipIfUnavailableAsync();
        var entry = NewEntry(); Track(entry);
        await provider.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await provider.DeleteAsync(entry));
        Assert.IsFalse(await provider.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Overwrite_existing_entry()
    {
        await SkipIfUnavailableAsync();
        var entry = NewEntry(); Track(entry);
        await provider.StoreAsync(entry, "first"u8.ToArray());
        await provider.StoreAsync(entry, "second"u8.ToArray());
        var result = await provider.RetrieveAsync(entry);
        Assert.IsNotNull(result);
        CollectionAssert.AreEqual("second"u8.ToArray(), result);
    }
}
