using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretStore.Tests;

[TestClass]
public class EncryptedJsonStoreTests : IDisposable
{
    private readonly string tempFile = Path.Combine(Path.GetTempPath(), $"sstore_test_{Guid.NewGuid():n}.tmp");
    private static readonly JsonSerializerOptions TestJsonOptions = new()
    {
        TypeInfoResolver = MyJsonContext.Default
    };

    public void Dispose()
    {
        if (File.Exists(tempFile))
            File.Delete(tempFile);
    }

    private EncryptedJsonStore CreateStore() => new(tempFile, TestJsonOptions);

    // ── Initial state ──────────────────────────────────────────────────────

    [TestMethod]
    public void Exists_returns_false_for_new_store()
    {
        var store = CreateStore();
        Assert.IsFalse(store.Exists);
    }

    [TestMethod]
    public void Count_returns_zero_for_new_store()
    {
        var store = CreateStore();
        Assert.AreEqual(0, store.Count);
    }

    [TestMethod]
    public void ListKeys_returns_empty_for_new_store()
    {
        var store = CreateStore();
        Assert.AreEqual(0, store.ListKeys().Count);
    }

    // ── Round-trip ─────────────────────────────────────────────────────────

    [TestMethod]
    public async Task Save_and_Load_roundtrip()
    {
        var key = ZeroKey();
        var store = CreateStore();
        store.Set("hello", "world");
        store.Set("foo", "bar");
        await store.SaveAsync(key);

        var loaded = CreateStore();
        await loaded.LoadAsync(key);

        Assert.AreEqual("world", loaded.Get("hello"));
        Assert.AreEqual("bar", loaded.Get("foo"));
        Assert.AreEqual(2, loaded.Count);
    }

    [TestMethod]
    public async Task Save_and_Load_with_real_random_key()
    {
        var key = RandomKey();
        var store = CreateStore();
        store.Set("data", "\u52A0\u5BC6\u6D4B\u8BD5");
        await store.SaveAsync(key);

        var loaded = CreateStore();
        await loaded.LoadAsync(key);
        Assert.AreEqual("\u52A0\u5BC6\u6D4B\u8BD5", loaded.Get("data"));
    }

    [TestMethod]
    public async Task Load_with_wrong_key_fails()
    {
        var store = CreateStore();
        store.Set("secret", "value");
        await store.SaveAsync(ZeroKey());

        var wrongKey = ZeroKey();
        wrongKey[0] = 0xAB;
        await Assert.ThrowsExactlyAsync<AuthenticationTagMismatchException>(() =>
            CreateStore().LoadAsync(wrongKey));
    }

    // ── Key validation ─────────────────────────────────────────────────────

    [TestMethod]
    public async Task Load_throws_on_wrong_key_size()
    {
        var ex = await Assert.ThrowsExactlyAsync<ArgumentException>(() =>
            CreateStore().LoadAsync(new byte[16]));
        StringAssert.Contains(ex.Message, "32 bytes");
    }

    [TestMethod]
    public async Task Save_throws_on_wrong_key_size()
    {
        var ex = await Assert.ThrowsExactlyAsync<ArgumentException>(() =>
            CreateStore().SaveAsync(new byte[16]));
        StringAssert.Contains(ex.Message, "32 bytes");
    }

    [TestMethod]
    public async Task Load_throws_on_null_key()
    {
        await Assert.ThrowsExactlyAsync<ArgumentNullException>(() =>
            CreateStore().LoadAsync(null!));
    }

    [TestMethod]
    public async Task Save_throws_on_null_key()
    {
        await Assert.ThrowsExactlyAsync<ArgumentNullException>(() =>
            CreateStore().SaveAsync(null!));
    }

    // ── Corruption and edge cases ──────────────────────────────────────────

    [TestMethod]
    public async Task Load_throws_on_too_small_file()
    {
        var key = ZeroKey();
        await File.WriteAllBytesAsync(tempFile, [1, 2, 3]);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            CreateStore().LoadAsync(key));
    }

    [TestMethod]
    public async Task Different_keys_produce_different_ciphertexts()
    {
        var store = CreateStore();
        store.Set("k", "v");

        var key1 = ZeroKey();
        key1[0] = 1;
        await store.SaveAsync(key1);
        var bytes1 = await File.ReadAllBytesAsync(tempFile);

        var key2 = ZeroKey();
        key2[0] = 2;
        await store.SaveAsync(key2);
        var bytes2 = await File.ReadAllBytesAsync(tempFile);

        CollectionAssert.AreNotEqual(bytes1, bytes2);
    }

    [TestMethod]
    public async Task Multiple_saves_overwrite_file()
    {
        var key = ZeroKey();
        var store = CreateStore();
        store.Set("a", "1");
        await store.SaveAsync(key);
        var size1 = new FileInfo(tempFile).Length;

        store.Set("b", "2");
        await store.SaveAsync(key);
        var size2 = new FileInfo(tempFile).Length;

        Assert.AreNotEqual(size1, size2);
    }

    // ── In-memory operations ───────────────────────────────────────────────

    [TestMethod]
    public void Set_get_delete_list()
    {
        var store = CreateStore();

        store.Set("a", "1");
        store.Set("b", "2");
        Assert.AreEqual("1", store.Get("a"));
        Assert.AreEqual("2", store.Get("b"));
        Assert.AreEqual(2, store.Count);

        Assert.IsTrue(store.Delete("a"));
        Assert.IsNull(store.Get("a"));
        Assert.AreEqual(1, store.Count);

        Assert.IsFalse(store.Delete("nonexistent"));

        var keys = store.ListKeys();
        Assert.AreEqual(1, keys.Count);
        Assert.IsTrue(keys.Contains("b"));
    }

    [TestMethod]
    public void Get_returns_null_for_missing_key()
    {
        var store = CreateStore();
        Assert.IsNull(store.Get("nonexistent"));
    }

    [TestMethod]
    public void Set_overwrites_existing_key()
    {
        var store = CreateStore();
        store.Set("k", "old");
        store.Set("k", "new");
        Assert.AreEqual("new", store.Get("k"));
        Assert.AreEqual(1, store.Count);
    }

    // ── Helpers ────────────────────────────────────────────────────────────

    private static byte[] ZeroKey() => new byte[32];

    private static byte[] RandomKey() => RandomNumberGenerator.GetBytes(32);
}

/// <summary>Source-generated JSON serializer context for AOT-safe serialization.</summary>
[JsonSerializable(typeof(Dictionary<string, string>))]
internal partial class MyJsonContext : JsonSerializerContext;
