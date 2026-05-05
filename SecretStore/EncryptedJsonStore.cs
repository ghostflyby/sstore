using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretStore;

/// <summary>AES-256-GCM encrypted JSON store for key-value pairs.</summary>
public class EncryptedJsonStore
{
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly string filePath;
    private Dictionary<string, string> entries = new(StringComparer.Ordinal);

    /// <param name="filePath">Path to the encrypted store file.</param>
    /// <param name="jsonOptions">
    /// Optional JSON serializer options (e.g. with a source-generated context for NativeAOT compatibility).
    /// Falls back to a reflection-based default when null.
    /// </param>
    public EncryptedJsonStore(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        this.filePath = filePath;
    }

    public bool Exists => File.Exists(filePath);
    public int Count => entries.Count;

    public async Task LoadAsync(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32) throw new ArgumentException("Key must be 32 bytes (256-bit).", nameof(key));

        var encrypted = await File.ReadAllBytesAsync(filePath);
        if (encrypted.Length < NonceSize + TagSize)
            throw new InvalidDataException("Encrypted store is too small.");

        var nonce = encrypted.AsSpan(0, NonceSize);
        var ciphertext = encrypted.AsSpan(NonceSize, encrypted.Length - NonceSize - TagSize);
        var tag = encrypted.AsSpan(encrypted.Length - TagSize);

        byte[] plaintext = new byte[ciphertext.Length];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);

        var json = Encoding.UTF8.GetString(plaintext);
        entries = JsonSerializer.Deserialize(json, MyJsonContext.Default.DictionaryStringString)
                  ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    public async Task SaveAsync(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32) throw new ArgumentException("Key must be 32 bytes (256-bit).", nameof(key));

        var json = JsonSerializer.Serialize(entries, MyJsonContext.Default.DictionaryStringString);
        var plaintext = Encoding.UTF8.GetBytes(json);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);

        // Write as: nonce || ciphertext || tag
        var dir = Path.GetDirectoryName(filePath);
        if (dir != null) Directory.CreateDirectory(dir);

        await using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None);
        await fs.WriteAsync(nonce);
        await fs.WriteAsync(ciphertext);
        await fs.WriteAsync(tag);
    }

    public string? Get(string key) =>
        entries.GetValueOrDefault(key);

    public void Set(string key, string value) =>
        entries[key] = value;

    public bool Delete(string key) =>
        entries.Remove(key);

    public IReadOnlyCollection<string> ListKeys() =>
        entries.Keys;
}

[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSourceGenerationOptions(WriteIndented = true)]
internal partial class MyJsonContext : JsonSerializerContext;