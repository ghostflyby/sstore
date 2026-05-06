namespace SecretStore;

/// <summary>Prompt-free metadata about a vault entry.</summary>
public sealed record VaultEntryMetadata(bool Exists, bool RequiresUserVerification)
{
    public static VaultEntryMetadata Missing { get; } = new(false, false);
    public static VaultEntryMetadata UserVerified { get; } = new(true, true);
    public static VaultEntryMetadata Unverified { get; } = new(true, false);
}
