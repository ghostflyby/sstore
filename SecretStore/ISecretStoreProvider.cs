namespace SecretStore;

public interface ISecretStoreProvider
{
    string Name { get; }
    static virtual Task<ISecretStoreProvider?> CreateAsync() => Task.FromResult<ISecretStoreProvider?>(null);
    Task StoreAsync(string entryName, byte[] data);
    Task<byte[]?> RetrieveAsync(string entryName);
    Task<bool> DeleteAsync(string entryName);
    Task<bool> ContainsAsync(string entryName);
}
