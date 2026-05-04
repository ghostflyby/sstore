using System.Diagnostics;
using System.Text;

namespace SecretStore.Backends;

/// <summary>
/// Linux libsecret backend via the <c>secret-tool</c> CLI.
/// Falls back gracefully if the tool is not installed.
/// </summary>
public class LinuxSecretServiceProvider : ISecretStoreProvider
{
    private const string Tool = "secret-tool";
    private const string Service = "sstore";

    public string Name => "Linux-libsecret";
    public bool IsAvailable => IsToolAvailable();

    public async Task StoreAsync(string entryName, byte[] data)
    {
        var value = Convert.ToBase64String(data);
        var result = await RunAsync(Tool,
            $"store --label='{entryName}' service {Service} entry {entryName}");
        if (result.ExitCode != 0)
            throw new InvalidOperationException(
                $"secret-tool store failed: {result.Stderr}");

        // secret-tool can't store binary data directly; we store base64 and indicate it
        await RunAsync(Tool,
            $"store --label='{entryName}_b64' service {Service} entry {entryName}_b64",
            stdin: value);
    }

    public async Task<byte[]?> RetrieveAsync(string entryName)
    {
        var result = await RunAsync(Tool,
            $"lookup service {Service} entry {entryName}");

        if (result.ExitCode != 0)
            return null;

        // Try base64 first
        var b64Result = await RunAsync(Tool,
            $"lookup service {Service} entry {entryName}_b64");
        if (b64Result.ExitCode == 0 && !string.IsNullOrWhiteSpace(b64Result.Stdout))
            return Convert.FromBase64String(b64Result.Stdout.TrimEnd('\n'));

        // Fallback: treat as UTF-8
        if (!string.IsNullOrWhiteSpace(result.Stdout))
            return Encoding.UTF8.GetBytes(result.Stdout.TrimEnd('\n'));

        return null;
    }

    public async Task<bool> DeleteAsync(string entryName)
    {
        var result = await RunAsync(Tool,
            $"clear service {Service} entry {entryName}");
        await RunAsync(Tool,
            $"clear service {Service} entry {entryName}_b64");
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
