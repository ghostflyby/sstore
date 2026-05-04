namespace SecretStore.Tests;

[TestClass]
public class BackendFactoryTests
{
    [TestMethod]
    public void CreateBestAvailable_does_not_throw()
    {
        try { BackendFactory.CreateBestAvailable(); }
        catch { Assert.Fail("CreateBestAvailable threw"); }
    }

    [TestMethod]
    public void CreateBestAvailable_returns_first_available_provider()
    {
        var provider = BackendFactory.CreateBestAvailable();

        if (!OperatingSystem.IsMacOS()) return;
        Assert.IsNotNull(provider);
        StringAssert.Contains(provider.Name, "Keychain");
    }

    [TestMethod]
    public void Registration_order_is_respected()
    {
        // Register a "never available" provider AFTER built-ins
        // The built-in (MacOS-Keychain on macOS) should still be selected
        var unavailable = new NeverAvailableProvider();
        BackendFactory.Register(() => unavailable);

        var provider = BackendFactory.CreateBestAvailable();

        if (!OperatingSystem.IsMacOS()) return;
        Assert.IsNotNull(provider);
        Assert.AreNotEqual("NeverAvailable", provider.Name);
    }

    private class NeverAvailableProvider : ISecretStoreProvider
    {
        public string Name => "NeverAvailable";
        public bool IsAvailable => false;
        public Task StoreAsync(string entryName, byte[] data) => Task.CompletedTask;
        public Task<byte[]?> RetrieveAsync(string entryName) => Task.FromResult<byte[]?>(null);
        public Task<bool> DeleteAsync(string entryName) => Task.FromResult(false);
        public Task<bool> ContainsAsync(string entryName) => Task.FromResult(false);
    }
}
