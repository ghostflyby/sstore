using System.CommandLine;
using System.CommandLine.Parsing;
using SecretStore;

// ── Register backends ──────────────────────────────────────────────────────
// Built-in (Windows CredMan, Linux secret-tool / kwallet-query) register
// automatically on first access to BackendFactory.
// macOS backend requires explicit registration (separate assembly, net10.0-macos).
#if MACOS
SecretStore.MacOS.Registration.Register();
#endif

// ── Build CLI ──────────────────────────────────────────────────────────────
var root = new RootCommand("Cross-platform secret key-value store");
var initCmd = new Command("init", "Initialize a new secret store");

var setKeyArg = new Argument<string>("key") { Description = "The secret key" };
var setValueArg = new Argument<string>("value") { Description = "The secret value" };
var setCmd = new Command("set", "Set a secret value") { setKeyArg, setValueArg };

var getKeyArg = new Argument<string>("key") { Description = "The key to look up" };
var getCmd = new Command("get", "Get a secret value") { getKeyArg };

var listCmd = new Command("list", "List all stored keys");

var deleteKeyArg = new Argument<string>("key") { Description = "The key to delete" };
var deleteCmd = new Command("delete", "Delete a secret") { deleteKeyArg };

var infoCmd = new Command("info", "Show store and backend information");

root.Add(initCmd);
root.Add(setCmd);
root.Add(getCmd);
root.Add(listCmd);
root.Add(deleteCmd);
root.Add(infoCmd);

// ── Handlers ───────────────────────────────────────────────────────────────
initCmd.SetAction(async (ParseResult _) =>
{
    var provider = BackendFactory.CreateBestAvailable()
                   ?? throw new InvalidOperationException(
                       "No platform secret-store backend available. " +
                       "Ensure you're on a supported OS with a desktop session.");

    var mgr = new StoreManager(provider);

    if (await mgr.IsInitializedAsync())
    {
        Console.Error.WriteLine("Error: Store is already initialized.");
        return 1;
    }

    await mgr.InitializeAsync();
    Console.WriteLine($"Initialized store at {mgr.StorePath}");
    Console.WriteLine($"Backend: {provider.Name}");
    return 0;
});

setCmd.SetAction(async (ParseResult parseResult) =>
{
    var key = parseResult.GetValue(setKeyArg);
    var value = parseResult.GetValue(setValueArg);
    if (key is null || value is null) return 1;

    var (mgr, code) = await OpenStoreAsync();
    if (mgr is null) return code;

    await mgr.SetAsync(key, value);
    Console.WriteLine($"Set '{key}'.");
    return 0;
});

getCmd.SetAction(async (ParseResult parseResult) =>
{
    var key = parseResult.GetValue(getKeyArg);
    if (key is null) return 1;

    var (mgr, code) = await OpenStoreAsync();
    if (mgr is null) return code;

    var value = await mgr.GetAsync(key);
    if (value is null)
    {
        Console.Error.WriteLine($"Key '{key}' not found.");
        return 1;
    }

    Console.Write(value);
    return 0;
});

listCmd.SetAction(async (ParseResult _) =>
{
    var (mgr, code) = await OpenStoreAsync();
    if (mgr is null) return code;

    var keys = await mgr.ListKeysAsync();
    if (keys.Count == 0)
    {
        Console.WriteLine("(empty)");
        return 0;
    }

    foreach (var key in keys)
        Console.WriteLine(key);

    return 0;
});

deleteCmd.SetAction(async (ParseResult parseResult) =>
{
    var key = parseResult.GetValue(deleteKeyArg);
    if (key is null) return 1;

    var (mgr, code) = await OpenStoreAsync();
    if (mgr is null) return code;

    var removed = await mgr.DeleteAsync(key);
    if (!removed)
    {
        Console.Error.WriteLine($"Key '{key}' not found.");
        return 1;
    }

    Console.WriteLine($"Deleted '{key}'.");
    return 0;
});

infoCmd.SetAction(async (ParseResult _) =>
{
    var provider = BackendFactory.CreateBestAvailable();
    if (provider is null)
    {
        Console.WriteLine("No platform secret-store backend detected.");
        return 1;
    }

    var mgr = new StoreManager(provider);
    var initialized = await mgr.IsInitializedAsync();

    Console.WriteLine($"Backend:      {provider.Name}");
    Console.WriteLine($"Store path:   {mgr.StorePath}");
    Console.WriteLine($"Initialized:  {initialized}");

    if (initialized)
    {
        await mgr.OpenAsync();
        Console.WriteLine($"Entry count:  {await mgr.CountAsync()}");
    }

    return 0;
});

// ── Helpers ────────────────────────────────────────────────────────────────
async Task<(StoreManager? Manager, int ExitCode)> OpenStoreAsync()
{
    var provider = BackendFactory.CreateBestAvailable();
    if (provider is null)
    {
        Console.Error.WriteLine("No platform secret-store backend available.");
        return (null, 1);
    }

    var mgr = new StoreManager(provider);
    if (!await mgr.IsInitializedAsync())
    {
        Console.Error.WriteLine("Store not initialized. Run 'sstore init' first.");
        return (null, 1);
    }

    await mgr.OpenAsync();
    return (mgr, 0);
}

return await root.Parse(args).InvokeAsync();
