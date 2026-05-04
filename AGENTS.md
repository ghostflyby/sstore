# AGENTS.md — sstore / SecretStore

## Project Overview

Cross-platform secret key-value store.
**Architecture**: Master key in platform vault + AES-256-GCM encrypted JSON store file.
**CLI tool**: `sstore` (System.CommandLine 2.0).
**Library**: `SecretStore` (core), `SecretStore.MacOS` (macOS backend, net10.0).

## Project Structure

```
sstore.slnx
├── SecretStore/                     # net10.0 class library
│   ├── ISecretStoreProvider.cs       — Platform vault abstraction
│   ├── BackendFactory.cs             — Provider registry + auto-detect
│   ├── EncryptedJsonStore.cs         — AES-256-GCM + JSON file store
│   ├── StoreManager.cs               — High-level lifecycle + CRUD
│   └── Backends/
│       ├── WindowsCredentialManagerProvider.cs  — P/Invoke → advapi32
│       ├── LinuxSecretServiceProvider.cs        — secret-tool CLI
│       └── LinuxKWalletProvider.cs              — kwallet-query CLI
│
├── SecretStore.MacOS/              # net10.0 class library
│   ├── MacOSKeychainProvider.cs     — macOS `security` CLI tool wrapper
│   └── Registration.cs              — Self-registration hook
│
└── sstore/                         # net10.0 CLI
    └── Program.cs                   — System.CommandLine commands
```

## Build

```bash
dotnet build
dotnet run --project sstore -- --help
```

## Key Design Decisions

### Option B: Master key in vault + encrypted local store
- Platform vault stores one 256-bit master key.
- `~/.sstore/store.enc` holds AES-256-GCM encrypted JSON (nonce || ciphertext || tag).
- Enables fast listing, export/import, no vault entry limits.

### Platform Backend Selection
1. **macOS** → `MacOSKeychainProvider` (shell `/usr/bin/security`)
2. **Windows** → `WindowsCredentialManagerProvider` (P/Invoke `advapi32.dll`)
3. **Linux/GNOME** → `LinuxSecretServiceProvider` (shell `secret-tool`)
4. **Linux/KDE** → `LinuxKWalletProvider` (shell `kwallet-query`)

All backends are compiled into every build; `IsAvailable` gates on runtime platform detection.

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

## Known Issues

- **macOS Keychain write access**: `security add-generic-password` may return `errSecAuthFailed` (exit 161) if the terminal process hasn't been granted Keychain access. Fix: run `security unlock-keychain` first, or grant Keychain access in Keychain Access.app.
- **macOS native AOT**: Targeting `net10.0-macos` forces an `.app` bundle (the native binary has hard-coded dyld paths into `Contents/MonoBundle/`). Decision: skipped `net10.0-macos` TFM; the macOS backend uses `security` CLI from a plain `net10.0` process instead.
- **Linux backends**: Currently use `secret-tool` / `kwallet-query` shell commands. Could be replaced with direct D-Bus calls.
- **Windows backend**: Untested on actual Windows; P/Invoke signatures are standard.
