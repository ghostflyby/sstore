# AGENTS.md — sstore / SecretStore

## Project Overview

Cross-platform secret key-value store.
**Architecture**: Master key in platform vault + AES-256-GCM encrypted JSON store file.
**CLI tool**: `sstore` (System.CommandLine 2.0).
**Library**: `SecretStore` — single net10.0 project with all backends.

## Project Structure

```
sstore.slnx
├── SecretStore/                     # net10.0 class library
│   ├── ISecretStoreProvider.cs
│   ├── BackendFactory.cs
│   ├── EncryptedJsonStore.cs
│   ├── StoreManager.cs
│   └── Backends/
│       ├── MacOSKeychainProvider.cs           — macOS `security` CLI
│       ├── WindowsCredentialManagerProvider.cs  — P/Invoke → advapi32
│       ├── LinuxSecretServiceProvider.cs        — secret-tool CLI
│       └── LinuxKWalletProvider.cs              — kwallet-query CLI
│
├── SecretStore.Tests/              # net10.0 (MTP + MSTest 3.x)
│   ├── EncryptedJsonStoreTests.cs
│   ├── BackendFactoryTests.cs
│   ├── StoreManagerTests.cs
│   └── Fakes/
│       └── InMemoryVaultProvider.cs
│
└── sstore/                         # net10.0 CLI (NativeAOT)
    └── Program.cs
```

## Build & Test

```bash
dotnet build
dotnet run --project SecretStore.Tests   # MTP runner (not dotnet test)
dotnet run --project sstore -- --help
```

## Key Design Decisions

### Option B: Master key in vault + encrypted local store
- Platform vault stores one 256-bit master key.
- `~/.sstore/store.enc` holds AES-256-GCM encrypted JSON (nonce || ciphertext || tag).

### macOS TFM avoided
- `net10.0-macos` always produces `.app` bundle (hard-coded dyld paths).
- macOS backend uses `/usr/bin/security` CLI from plain `net10.0` — no macOS-specific APIs.

### Testing: MSTest + Microsoft.Testing.Platform
- Uses MSTest 3.x with `EnableMSTestRunner=true` (native MTP runner).
- `dotnet test` is incompatible with MTP; use `dotnet run --project SecretStore.Tests`.
- In-memory vault (`InMemoryVaultProvider`) for StoreManager tests.

### Platform Backend Selection
1. **macOS** → `MacOSKeychainProvider` (shell `/usr/bin/security`)
2. **Windows** → `WindowsCredentialManagerProvider` (P/Invoke `advapi32.dll`)
3. **Linux/GNOME** → `LinuxSecretServiceProvider` (shell `secret-tool`)
4. **Linux/KDE** → `LinuxKWalletProvider` (shell `kwallet-query`)

All backends compiled into every build; `IsAvailable` gates on runtime platform detection.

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

- **macOS Keychain write access**: `security add-generic-password` may return
  `errSecAuthFailed` (exit 161) if terminal hasn't been granted Keychain access.
- **Linux backends**: Use `secret-tool` / `kwallet-query` shell commands.
- **Windows backend**: Untested on actual Windows.
