namespace SecretStore;

/// <summary>Platform-native secret vault abstraction.</summary>
public interface ISecretStoreProvider
{
    string Name { get; }
    ValueTask<bool> IsAvailableAsync();
    Task StoreAsync(string entryName, byte[] data);
    Task<byte[]?> RetrieveAsync(string entryName);
    Task<bool> DeleteAsync(string entryName);
    Task<bool> ContainsAsync(string entryName);

    static virtual Task<ISecretStoreProvider> CreateAsync()
    {
        throw new NotSupportedException($"{nameof(ISecretStoreProvider)} does not support direct instantiation. Use {nameof(BackendFactory)} to create an instance of the best available provider for the current platform.");
    }
}