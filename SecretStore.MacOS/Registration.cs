namespace SecretStore.MacOS;

/// <summary>Registration entry-point for the macOS Keychain backend.</summary>
public static class Registration
{
    /// <summary>
    /// Register the macOS Keychain provider with BackendFactory.
    /// Call this once at startup (e.g. from Program.cs via #if MACOS).
    /// </summary>
    public static void Register() =>
        BackendFactory.Register(() => new MacOSKeychainProvider());
}
