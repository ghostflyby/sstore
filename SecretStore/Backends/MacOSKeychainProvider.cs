using System.Diagnostics;
using System.Text;
using System.Runtime.InteropServices;

namespace SecretStore.Backends;

/// <summary>
/// macOS Keychain backend via the built-in <c>security</c> CLI tool.
/// The <c>security</c> tool ships with macOS and is the most reliable way
/// to access the Keychain from a console application without dealing with
/// Security.framework binding quirks.
/// </summary>
public class MacOSKeychainProvider : ISecretStoreProvider
{
    public string Name => "macOS-Keychain";
    public bool IsAvailable => RuntimeInformation.IsOSPlatform(OSPlatform.OSX);

    public Task StoreAsync(string entryName, byte[] data)
    {
        var b64 = Convert.ToBase64String(data);
        var (rc, err) = RunSecurity(
            $"add-generic-password -a \"{Escape(entryName)}\" " +
            $"-s sstore -w {b64} -U"); // -U = update existing

        if (rc != 0)
            throw new InvalidOperationException(
                $"security add-generic-password failed (exit {rc}): {err}\n" +
                "Ensure your Mac has Keychain access enabled for Terminal / this app. " +
                "Try: 'security unlock-keychain'");

        return Task.CompletedTask;
    }

    public Task<byte[]?> RetrieveAsync(string entryName)
    {
        var (rc, stdout, _) = RunSecurityWithOutput(
            $"find-generic-password -a \"{Escape(entryName)}\" " +
            $"-s sstore -w");

        if (rc != 0)
            return Task.FromResult<byte[]?>(null);

        var output = stdout.TrimEnd('\n');
        if (string.IsNullOrWhiteSpace(output))
            return Task.FromResult<byte[]?>(null);

        try { return Task.FromResult<byte[]?>(Convert.FromBase64String(output)); }
        catch { return Task.FromResult<byte[]?>(Encoding.UTF8.GetBytes(output)); }
    }

    public Task<bool> DeleteAsync(string entryName)
    {
        var (rc, _) = RunSecurity(
            $"delete-generic-password -a \"{Escape(entryName)}\" -s sstore");
        // Exit code 0 = deleted, non-zero = not found or error
        return Task.FromResult(rc == 0);
    }

    public async Task<bool> ContainsAsync(string entryName) =>
        await RetrieveAsync(entryName) is not null;

    // ── Helpers ────────────────────────────────────────────────────────────

    private static string Escape(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    private static (int ExitCode, string Stderr) RunSecurity(string args)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "/usr/bin/security",
            Arguments = args,
            RedirectStandardError = true,
            UseShellExecute = false
        })!;
        proc.WaitForExit();
        var err = proc.StandardError.ReadToEnd();
        return (proc.ExitCode, err);
    }

    private static (int ExitCode, string Stdout, string Stderr) RunSecurityWithOutput(string args)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "/usr/bin/security",
            Arguments = args,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        })!;
        proc.WaitForExit();
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        return (proc.ExitCode, stdout, stderr);
    }
}
