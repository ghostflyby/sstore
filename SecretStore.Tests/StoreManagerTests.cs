using SecretStore.Tests.Fakes;

namespace SecretStore.Tests;

[TestClass]
public class StoreManagerTests
{
    private InMemoryVaultProvider _vault = null!;
    private StoreManager _manager = null!;

    private static readonly string StorePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".sstore", "store.enc");

    [TestInitialize]
    public void Setup()
    {
        CleanStore();
        _vault = new InMemoryVaultProvider();
        _manager = new StoreManager(_vault);
    }

    [TestCleanup]
    public void Cleanup()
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
        StringAssert.EndsWith(_manager.StorePath.Replace('\\', '/'), "/.sstore/store.enc");
    }

    [TestMethod]
    public void Vault_returns_configured_provider()
    {
        Assert.AreSame(_vault, _manager.Vault);
    }

    [TestMethod]
    public void IsReady_returns_false_before_init()
    {
        Assert.IsFalse(_manager.IsReady);
    }

    [TestMethod]
    public async Task IsInitializedAsync_returns_false_for_new_store()
    {
        Assert.IsFalse(await _manager.IsInitializedAsync());
    }

    // ── Initialize ─────────────────────────────────────────────────────────

    [TestMethod]
    public async Task InitializeAsync_creates_store_file()
    {
        await _manager.InitializeAsync();

        Assert.IsTrue(await _manager.IsInitializedAsync());
        Assert.IsTrue(File.Exists(StorePath));
        Assert.IsTrue(_manager.IsReady);

        var fileSize = new FileInfo(StorePath).Length;
        Assert.IsTrue(fileSize > 0);
    }

    [TestMethod]
    public async Task InitializeAsync_throws_if_already_initialized()
    {
        await _manager.InitializeAsync();
        var ex = await Assert.ThrowsExceptionAsync<InvalidOperationException>(
            () => _manager.InitializeAsync());
        StringAssert.Contains(ex.Message, "already initialized");
    }

    // ── Full lifecycle ─────────────────────────────────────────────────────

    [TestMethod]
    public async Task Set_and_get_roundtrip()
    {
        await _manager.InitializeAsync();

        await _manager.SetAsync("key1", "value1");
        Assert.AreEqual("value1", await _manager.GetAsync("key1"));
    }

    [TestMethod]
    public async Task Set_overwrites_existing_key()
    {
        await _manager.InitializeAsync();

        await _manager.SetAsync("k", "old");
        await _manager.SetAsync("k", "new");
        Assert.AreEqual("new", await _manager.GetAsync("k"));
    }

    [TestMethod]
    public async Task Get_returns_null_for_missing_key()
    {
        await _manager.InitializeAsync();
        Assert.IsNull(await _manager.GetAsync("nonexistent"));
    }

    [TestMethod]
    public async Task ListKeys_returns_all_keys()
    {
        await _manager.InitializeAsync();
        await _manager.SetAsync("a", "1");
        await _manager.SetAsync("b", "2");

        var keys = await _manager.ListKeysAsync();
        Assert.AreEqual(2, keys.Count);
        Assert.IsTrue(keys.Contains("a"));
        Assert.IsTrue(keys.Contains("b"));
    }

    [TestMethod]
    public async Task Delete_removes_key()
    {
        await _manager.InitializeAsync();
        await _manager.SetAsync("x", "y");

        Assert.IsTrue(await _manager.DeleteAsync("x"));
        Assert.IsNull(await _manager.GetAsync("x"));
    }

    [TestMethod]
    public async Task Delete_non_existent_returns_false()
    {
        await _manager.InitializeAsync();
        Assert.IsFalse(await _manager.DeleteAsync("ghost"));
    }

    [TestMethod]
    public async Task Count_returns_correct_number()
    {
        await _manager.InitializeAsync();
        Assert.AreEqual(0, await _manager.CountAsync());

        await _manager.SetAsync("a", "1");
        Assert.AreEqual(1, await _manager.CountAsync());

        await _manager.SetAsync("b", "2");
        Assert.AreEqual(2, await _manager.CountAsync());

        await _manager.DeleteAsync("a");
        Assert.AreEqual(1, await _manager.CountAsync());
    }

    // ── Persistence across instances ───────────────────────────────────────

    [TestMethod]
    public async Task New_manager_instance_loads_existing_store()
    {
        await _manager.InitializeAsync();
        await _manager.SetAsync("persist-me", "yes");

        var mgr2 = new StoreManager(_vault);
        Assert.AreEqual("yes", await mgr2.GetAsync("persist-me"));
    }

    [TestMethod]
    public async Task Get_throws_if_not_initialized()
    {
        var ex = await Assert.ThrowsExceptionAsync<InvalidOperationException>(
            () => _manager.GetAsync("anything"));
        StringAssert.Contains(ex.Message, "not initialized");
    }

    // ── Error handling ─────────────────────────────────────────────────────

    [TestMethod]
    public void Constructor_throws_on_null_vault()
    {
        Assert.ThrowsException<ArgumentNullException>(() => new StoreManager(null!));
    }
}
