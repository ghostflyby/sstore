namespace SecretStore.Tests;

[TestClass]
public class BackendFactoryTests
{
    [TestMethod]
    public async Task CreateBestAvailable_does_not_throw()
    {
        try { await BackendFactory.CreateBestAvailableAsync(); }
        catch { Assert.Fail("CreateBestAvailable threw"); }
    }

    [TestMethod]
    public async Task CreateBestAvailable_returns_first_available_provider()
    {
        var provider = await BackendFactory.CreateBestAvailableAsync();
        if (!OperatingSystem.IsMacOS()) return;
        Assert.IsNotNull(provider);
        StringAssert.Contains(provider.Name, "Keychain");
    }

    [TestMethod]
    public async Task Registration_order_is_respected()
    {
        BackendFactory.Register(() => Task.FromResult<ISecretStoreProvider?>(new NeverAvailableProvider()));
        var provider = await BackendFactory.CreateBestAvailableAsync();
        if (!OperatingSystem.IsMacOS()) return;
        Assert.IsNotNull(provider);
        Assert.AreNotEqual("NeverAvailable", provider.Name);
    }

    private class NeverAvailableProvider : ISecretStoreProvider
    {
        public string Name => "NeverAvailable";
        
        public static Task<ISecretStoreProvider?> CreateAsync() => Task.FromResult<ISecretStoreProvider?>(new NeverAvailableProvider());
        public Task StoreAsync(string entryName, byte[] data) => Task.CompletedTask;
        public Task<byte[]?> RetrieveAsync(string entryName) => Task.FromResult<byte[]?>(null);
        public Task<bool> DeleteAsync(string entryName) => Task.FromResult(false);
        public Task<bool> ContainsAsync(string entryName) => Task.FromResult(false);
    }
}
