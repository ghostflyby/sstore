# AGENTS.md — sstore / SecretStore

## Project Overview

Cross-platform secret key-value store.  
**Architecture**: Master key in platform vault + AES-256-GCM encrypted JSON store file.  
**CLI tool**: `sstore` (System.CommandLine 2.0).  
**Library**: `SecretStore` (core), `SecretStore.MacOS` (macOS backend).

## Project Structure

```
sstore.slnx
├── SecretStore/                     # net10.0; net10.0-macos class library
│   ├── ISecretStoreProvider.cs       — Platform vault abstraction
│   ├── BackendFactory.cs             — Provider registry + auto-detect
│   ├── EncryptedJsonStore.cs         — AES-256-GCM + JSON file store
│   ├── StoreManager.cs               — High-level lifecycle + CRUD
│   └── Backends/
│       ├── WindowsCredentialManagerProvider.cs  — P/Invoke → advapi32
│       ├── LinuxSecretServiceProvider.cs        — secret-tool CLI
│       └── LinuxKWalletProvider.cs              — kwallet-query CLI
│
├── SecretStore.MacOS/              # net10.0-macos class library
│   ├── MacOSKeychainProvider.cs     — macOS `security` CLI tool wrapper
│   └── Registration.cs              — Self-registration hook
│
└── sstore/                         # CLI (net10.0; net10.0-macos multi-target)
    └── Program.cs                   — System.CommandLine commands
```

## Build Commands

```bash
# Windows / Linux (net10.0)
dotnet build sstore/sstore.csproj -f net10.0
dotnet run --project sstore/sstore.csproj -f net10.0 -- --help

# macOS native (net10.0-macos)
dotnet build sstore/sstore.csproj -f net10.0-macos
./sstore/bin/Debug/net10.0-macos/osx-arm64/sstore.app/Contents/MacOS/sstore --help
```

## Key Design Decisions

### Option B: Master key in vault + encrypted local store
- Platform vault stores one 256-bit master key.
- `~/.sstore/store.enc` holds AES-256-GCM encrypted JSON (nonce || ciphertext || tag).
- Enables fast listing, export/import, no vault entry limits.

### macOS Backend
- Uses the built-in macOS `security` CLI tool (`/usr/bin/security`).
- Reliable, no P/Invoke complexity, works with hardened runtime.
- Targeted Keychain service: `sstore`.
- Alternative (for future): direct P/Invoke to Security.framework `SecItemAdd`/`SecItemCopyMatching`/`SecItemDelete`.

### Platform Backend Selection
1. **macOS** → `MacOSKeychainProvider` (shell `security` tool)
2. **Windows** → `WindowsCredentialManagerProvider` (P/Invoke `advapi32.dll`)
3. **Linux/GNOME** → `LinuxSecretServiceProvider` (shell `secret-tool`)
4. **Linux/KDE** → `LinuxKWalletProvider` (shell `kwallet-query`)

## API Surface

```csharp
public interface ISecretStoreProvider
{
    string Name { get; }
    bool IsAvailable { get; }
    Task StoreAsync(string entryName, byte[] data);
    Task<byte[]?> RetrieveAsync(string entryName);
    Task<bool> DeleteAsync(string entryName);
    Task<bool> ContainsAsync(string entryName);
}
```

## CLI Commands (`sstore`)

```
sstore init              — generate master key, store in vault, create empty store
sstore set <key> <value> — encrypt and persist key-value pair
sstore get <key>         — retrieve and decrypt value
sstore list              — list all stored keys
sstore delete <key>      — remove a key-value pair
sstore info              — show backend, store path, initialized state, entry count
```

## CLI Handler API (System.CommandLine v2)

```csharp
var cmd = new Command("verb", "description") { myArg };
cmd.SetAction(async (ParseResult pr) => {
    var v = pr.GetValue(myArg);
    return 0;  // exit code
});
return await root.Parse(args).InvokeAsync();
```

Arguments: single-param constructor, Description property:
```csharp
var keyArg = new Argument<string>("key") { Description = "The key" };
```

## macOS Build Notes

- `secret-tool` and `kwallet-query` don't exist on macOS — they check `OperatingSystem.IsLinux()` so they return `IsAvailable=false`.
- For `net10.0-macos` build, `#define MACOS` is added via a conditional `DefineConstants` in the csproj.
- The macOS workload version `26.2.10233` has a strict Xcode check (equality on `major.minor`) — we set `<ValidateXcodeVersion>false</ValidateXcodeVersion>` to bypass.
- `ApplicationId` is required for macOS native bundle: currently `com.sstore.cli`.
- The `net10.0-macos` build produces a `.app` bundle with a native executable.

## Known Issues

- **macOS Keychain write access**: `security add-generic-password` may return `errSecAuthFailed` (exit 161) if the terminal process hasn't been granted Keychain access. This is a macOS permission issue, not a code bug. Fix: run `security unlock-keychain` first, or grant Keychain access to Terminal in Keychain Access.app.
- **Xcode version mismatch**: The macOS SDK (26.2.x) requires Xcode 26.3 but works with Xcode 26.4+ when `ValidateXcodeVersion=false` is set.
- **Linux backends**: Currently use `secret-tool` / `kwallet-query` shell commands. Could be replaced with direct D-Bus calls via `Tmds.DBus` for better reliability.
- **Windows backend**: Untested on actual Windows; the P/Invoke signatures are standard and should work.
