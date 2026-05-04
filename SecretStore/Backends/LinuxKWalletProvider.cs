using System.Diagnostics;
using System.Text;

namespace SecretStore.Backends;

/// <summary>
/// Linux KWallet backend via <c>kwallet-query</c> CLI.
/// Falls back gracefully if the tool is not installed or no wallet is open.
/// </summary>
public class LinuxKWalletProvider : ISecretStoreProvider
{
    private const string Tool = "kwallet-query";
    private const string WalletName = "sstore";
    private const string Folder = "SecretStore";

    public string Name => "Linux-KWallet";
    public bool IsAvailable => IsToolAvailable();

    public async Task StoreAsync(string entryName, byte[] data)
    {
        var value = Convert.ToBase64String(data);
        var result = await RunAsync(Tool,
            $"--write-password {entryName} --folder {Folder} {WalletName}",
            stdin: value);

        if (result.ExitCode != 0)
            throw new InvalidOperationException(
                $"kwallet-query write failed: {result.Stderr}");
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        var result = await RunAsync(Tool,
            $"--read-password {entryName} --folder {Folder} {WalletName}");

        if (result.ExitCode != 0)
            return null;

        var output = result.Stdout.TrimEnd('\n');
        if (string.IsNullOrWhiteSpace(output))
            return null;

        // Try base64 decode first
        try { return Convert.FromBase64String(output); }
        catch { return Encoding.UTF8.GetBytes(output); }
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        // kwallet-query doesn't have a delete command; write empty
        var result = await RunAsync(Tool,
            $"--write-password {entryName} --folder {Folder} {WalletName}",
            stdin: "");
        return result.ExitCode == 0;
    }

    public async Task<bool> ContainsAsync(string entryName) =>
        await RetrieveAsync(entryName) is not null;

    private static bool IsToolAvailable()
    {
        if (!OperatingSystem.IsLinux()) return false;
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "which",
                Arguments = Tool,
                RedirectStandardOutput = true,
                UseShellExecute = false
            });
            proc?.WaitForExit(1000);
            return proc?.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunAsync(
        string fileName, string arguments, string? stdin = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin is not null,
            UseShellExecute = false
        };

        using var proc = new Process();
        proc.StartInfo = psi;
        proc.Start();

        if (stdin is not null)
        {
            await proc.StandardInput.WriteAsync(stdin);
            proc.StandardInput.Close();
        }

        var stdout = await proc.StandardOutput.ReadToEndAsync();
        var stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        return (proc.ExitCode, stdout, stderr);
    }
}
