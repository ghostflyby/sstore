using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecretStore;

/// <summary>AES-256-GCM encrypted JSON store for key-value pairs.</summary>
public class EncryptedJsonStore
{
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly string _filePath;
    private Dictionary<string, string> _entries = new(StringComparer.Ordinal);

    public EncryptedJsonStore(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        _filePath = filePath;
    }

    public bool Exists => File.Exists(_filePath);
    public int Count => _entries.Count;

    public async Task LoadAsync(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32) throw new ArgumentException("Key must be 32 bytes (256-bit).", nameof(key));

        var encrypted = await File.ReadAllBytesAsync(_filePath);
        if (encrypted.Length < NonceSize + TagSize)
            throw new InvalidDataException("Encrypted store is too small.");

        var nonce = encrypted.AsSpan(0, NonceSize);
        var ciphertext = encrypted.AsSpan(NonceSize, encrypted.Length - NonceSize - TagSize);
        var tag = encrypted.AsSpan(encrypted.Length - TagSize);

        byte[] plaintext = new byte[ciphertext.Length];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);

        var json = Encoding.UTF8.GetString(plaintext);
        _entries = JsonSerializer.Deserialize<Dictionary<string, string>>(json)
                   ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    public async Task SaveAsync(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32) throw new ArgumentException("Key must be 32 bytes (256-bit).", nameof(key));

        var json = JsonSerializer.Serialize(_entries);
        var plaintext = Encoding.UTF8.GetBytes(json);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);

        // Write as: nonce || ciphertext || tag
        var dir = Path.GetDirectoryName(_filePath);
        if (dir != null) Directory.CreateDirectory(dir);

        await using var fs = new FileStream(_filePath, FileMode.Create, FileAccess.Write, FileShare.None);
        await fs.WriteAsync(nonce);
        await fs.WriteAsync(ciphertext);
        await fs.WriteAsync(tag);
    }

    public string? Get(string key) =>
        _entries.TryGetValue(key, out var value) ? value : null;

    public void Set(string key, string value) =>
        _entries[key] = value;

    public bool Delete(string key) =>
        _entries.Remove(key);

    public IReadOnlyCollection<string> ListKeys() =>
        _entries.Keys;
}
