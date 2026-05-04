namespace SecretStore.MacOS;

    /// <summary>Registration entry-point for the macOS Keychain backend.</summary>
    public static class Registration
    {
        /// <summary>
        /// Register the macOS Keychain provider with BackendFactory.
        /// Called unconditionally; IsAvailable gates on OSPlatform.OSX.
    /// </summary>
    public static void Register() =>
        BackendFactory.Register(() => new MacOSKeychainProvider());
}
