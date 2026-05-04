namespace SecretStore;

/// <summary>Platform-native secret vault abstraction.</summary>
public interface ISecretStoreProvider
{
    string Name { get; }
    bool IsAvailable { get; }
    Task StoreAsync(string entryName, byte[] data);
    Task<byte[]?> RetrieveAsync(string entryName);
    Task<bool> DeleteAsync(string entryName);
    Task<bool> ContainsAsync(string entryName);
}
