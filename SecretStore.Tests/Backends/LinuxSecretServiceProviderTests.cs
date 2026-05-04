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
            try
            {
                await provider.DeleteAsync(entry);
            }
            catch
            {
                /* best-effort cleanup */
            }
        }
    }

    private void SkipIfUnavailable()
    {
        if (!provider.IsAvailable)
            Assert.Inconclusive($"Backend '{provider.Name}' is not available on this platform");
    }

    private static string NewEntry() => $"sstore_test_{Guid.NewGuid():n}";

    private void Track(string entry) => entries.Add(entry);

    [TestMethod]
    public void IsAvailable_on_linux_with_secret_service()
    {
        SkipIfUnavailable();
    }

    [TestMethod]
    public async Task Store_and_retrieve_roundtrip()
    {
        SkipIfUnavailable();
        var entry = NewEntry();
        Track(entry);

        await provider.StoreAsync(entry, "linux secret data"u8.ToArray());
        var result = await provider.RetrieveAsync(entry);

        Assert.IsNotNull(result);
        CollectionAssert.AreEqual("linux secret data"u8.ToArray(), result);
    }

    [TestMethod]
    public async Task Retrieve_non_existent_returns_null()
    {
        SkipIfUnavailable();
        var result = await provider.RetrieveAsync($"nonexistent_{Guid.NewGuid():n}");
        Assert.IsNull(result);
    }

    [TestMethod]
    public async Task Contains_returns_true_for_stored_entry()
    {
        SkipIfUnavailable();
        var entry = NewEntry();
        Track(entry);

        await provider.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await provider.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Delete_removes_entry()
    {
        SkipIfUnavailable();
        var entry = NewEntry();
        Track(entry);

        await provider.StoreAsync(entry, "data"u8.ToArray());
        Assert.IsTrue(await provider.DeleteAsync(entry));
        Assert.IsFalse(await provider.ContainsAsync(entry));
    }

    [TestMethod]
    public async Task Overwrite_existing_entry()
    {
        SkipIfUnavailable();
        var entry = NewEntry();
        Track(entry);

        await provider.StoreAsync(entry, "first"u8.ToArray());
        await provider.StoreAsync(entry, "second"u8.ToArray());

        var result = await provider.RetrieveAsync(entry);
        Assert.IsNotNull(result);
        CollectionAssert.AreEqual("second"u8.ToArray(), result);
    }
}