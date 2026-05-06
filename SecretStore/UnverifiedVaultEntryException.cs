namespace SecretStore;

/// <summary>Raised when an existing vault entry was not created with user verification.</summary>
public sealed class UnverifiedVaultEntryException(string message) : InvalidOperationException(message);