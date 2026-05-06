using SecretStore.Tests.Fakes;

namespace SecretStore.Tests;

[TestClass]
public class StoreManagerTests : IDisposable
{
    private static readonly string StorePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "sstore", "store.enc");

    private readonly StoreManager manager;
    private readonly InMemoryVaultProvider vault;

    public StoreManagerTests()
    {
        CleanStore();
        vault = new InMemoryVaultProvider();
        manager = new StoreManager(vault);
    }

    public void Dispose()
    {
        CleanStore();
    }

    private static void CleanStore()
    {
        if (File.Exists(StorePath))
            File.Delete(StorePath);
    }

    // ── Initial state ──────────────────────────────────────────────────────

    [TestMethod]
    public void StorePath_returns_default_path()
    {
        Assert.EndsWith("/sstore/store.enc", StoreManager.StorePath.Replace('\\', '/'));
    }

    [TestMethod]
    public void Vault_returns_configured_provider()
    {
        Assert.AreSame(vault, manager.Vault);
    }

    [TestMethod]
    public void IsReady_returns_false_before_init()
    {
        Assert.IsFalse(manager.IsReady);
    }

    [TestMethod]
    public async Task IsInitializedAsync_returns_false_for_new_store()
    {
        Assert.IsFalse(await manager.IsInitializedAsync());
    }

    [TestMethod]
    public async Task IsInitializedAsync_uses_metadata_without_authentication()
    {
        await manager.InitializeAsync();
        vault.ResetCallCounts();

        Assert.IsTrue(await manager.IsInitializedAsync());
        Assert.AreEqual(1, vault.MetadataCalls);
        Assert.AreEqual(0, vault.RetrieveCalls);
        Assert.AreEqual(0, vault.AuthenticationPrompts);
    }

    // ── Initialize ─────────────────────────────────────────────────────────

    [TestMethod]
    public async Task InitializeAsync_creates_store_file()
    {
        await manager.InitializeAsync();

        Assert.IsTrue(await manager.IsInitializedAsync());
        Assert.IsTrue(File.Exists(StorePath));
        Assert.IsTrue(manager.IsReady);

        var fileSize = new FileInfo(StorePath).Length;
        Assert.IsTrue(fileSize > 0);
    }

    [TestMethod]
    public async Task InitializeAsync_throws_if_already_initialized()
    {
        await manager.InitializeAsync();
        var ex = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => manager.InitializeAsync());
        StringAssert.Contains(ex.Message, "already initialized");
    }

    // ── Full lifecycle ─────────────────────────────────────────────────────

    [TestMethod]
    public async Task Set_and_get_roundtrip()
    {
        await manager.InitializeAsync();

        await manager.SetAsync("key1", "value1");
        Assert.AreEqual("value1", await manager.GetAsync("key1"));
    }

    [TestMethod]
    public async Task Set_overwrites_existing_key()
    {
        await manager.InitializeAsync();

        await manager.SetAsync("k", "old");
        await manager.SetAsync("k", "new");
        Assert.AreEqual("new", await manager.GetAsync("k"));
    }

    [TestMethod]
    public async Task Get_returns_null_for_missing_key()
    {
        await manager.InitializeAsync();
        Assert.IsNull(await manager.GetAsync("nonexistent"));
    }

    [TestMethod]
    public async Task ListKeys_returns_all_keys()
    {
        await manager.InitializeAsync();
        await manager.SetAsync("a", "1");
        await manager.SetAsync("b", "2");

        var keys = await manager.ListKeysAsync();
        Assert.AreEqual(2, keys.Count);
        Assert.IsTrue(keys.Contains("a"));
        Assert.IsTrue(keys.Contains("b"));
    }

    [TestMethod]
    public async Task Delete_removes_key()
    {
        await manager.InitializeAsync();
        await manager.SetAsync("x", "y");

        Assert.IsTrue(await manager.DeleteAsync("x"));
        Assert.IsNull(await manager.GetAsync("x"));
    }

    [TestMethod]
    public async Task Delete_non_existent_returns_false()
    {
        await manager.InitializeAsync();
        Assert.IsFalse(await manager.DeleteAsync("ghost"));
    }

    [TestMethod]
    public async Task Count_returns_correct_number()
    {
        await manager.InitializeAsync();
        Assert.AreEqual(0, await manager.CountAsync());

        await manager.SetAsync("a", "1");
        Assert.AreEqual(1, await manager.CountAsync());

        await manager.SetAsync("b", "2");
        Assert.AreEqual(2, await manager.CountAsync());

        await manager.DeleteAsync("a");
        Assert.AreEqual(1, await manager.CountAsync());
    }

    // ── Persistence across instances ───────────────────────────────────────

    [TestMethod]
    public async Task New_manager_instance_loads_existing_store()
    {
        await manager.InitializeAsync();
        await manager.SetAsync("persist-me", "yes");

        var mgr2 = new StoreManager(vault);
        Assert.AreEqual("yes", await mgr2.GetAsync("persist-me"));
    }

    [TestMethod]
    public async Task OpenAsync_retrieves_master_key_and_authenticates()
    {
        await manager.InitializeAsync();
        var mgr2 = new StoreManager(vault);
        vault.ResetCallCounts();

        await mgr2.OpenAsync();

        Assert.IsTrue(mgr2.IsReady);
        Assert.AreEqual(1, vault.RetrieveCalls);
        Assert.AreEqual(1, vault.AuthenticationPrompts);
    }

    [TestMethod]
    public async Task Get_throws_if_not_initialized()
    {
        var ex = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => manager.GetAsync("anything"));
        StringAssert.Contains(ex.Message, "not initialized");
    }

    [TestMethod]
    public async Task OpenAsync_surfaces_authentication_cancellation()
    {
        await manager.InitializeAsync();
        var mgr2 = new StoreManager(vault);
        vault.NextAuthenticationFailure = new SecretStoreAuthenticationException(
            "Device authentication canceled.");

        var ex = await Assert.ThrowsExactlyAsync<SecretStoreAuthenticationException>(mgr2.OpenAsync);
        Assert.Contains("canceled", ex.Message);
    }

    [TestMethod]
    public async Task OpenAsync_surfaces_unavailable_authentication()
    {
        await manager.InitializeAsync();
        var mgr2 = new StoreManager(vault);
        vault.NextAuthenticationFailure = new SecretStoreAuthenticationException(
            "Device authentication is unavailable.");

        var ex = await Assert.ThrowsExactlyAsync<SecretStoreAuthenticationException>(mgr2.OpenAsync);
        Assert.Contains("unavailable", ex.Message);
    }

    [TestMethod]
    public async Task OpenAsync_rejects_old_unverified_master_key()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        await vault.StoreUnverifiedAsync("sstore-master-key", key);

        var ex = await Assert.ThrowsExactlyAsync<UnverifiedVaultEntryException>(() => manager.OpenAsync());
        Assert.Contains("without user verification", ex.Message);
        Assert.Contains("Reinitialize", ex.Message);
        Assert.AreEqual(0, vault.RetrieveCalls);
        Assert.AreEqual(0, vault.AuthenticationPrompts);
    }

    // ── Error handling ─────────────────────────────────────────────────────

    [TestMethod]
    public void Constructor_throws_on_null_vault()
    {
        // ReSharper disable once NullableWarningSuppressionIsUsed
        Assert.ThrowsExactly<ArgumentNullException>(() => _ = new StoreManager(null!));
    }
}
