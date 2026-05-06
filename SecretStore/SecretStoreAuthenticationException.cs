namespace SecretStore;

/// <summary>Raised when platform user verification is canceled or unavailable.</summary>
public sealed class SecretStoreAuthenticationException : InvalidOperationException
{
    public SecretStoreAuthenticationException(string message)
        : base(message)
    {
    }

    public SecretStoreAuthenticationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
