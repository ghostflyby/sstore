using System.CommandLine;
using SecretStore;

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
initCmd.SetAction(async _ =>
{
    return await RunCommandAsync(async () =>
    {
        var provider = await BackendFactory.CreateBestAvailableAsync()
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
        Console.WriteLine($"Initialized store at {StoreManager.StorePath}");
        Console.WriteLine($"Backend: {provider.Name}");
        return 0;
    });
});

setCmd.SetAction(async parseResult =>
{
    return await RunCommandAsync(async () =>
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
});

getCmd.SetAction(async parseResult =>
{
    return await RunCommandAsync(async () =>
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
});

listCmd.SetAction(async _ =>
{
    return await RunCommandAsync(async () =>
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
});

deleteCmd.SetAction(async parseResult =>
{
    return await RunCommandAsync(async () =>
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
});

infoCmd.SetAction(async _ =>
{
    return await RunCommandAsync(async () =>
    {
        var provider = await BackendFactory.CreateBestAvailableAsync()
                       ?? throw new InvalidOperationException(
                           "No platform secret-store backend available. " +
                           "Ensure you're on a supported OS with a desktop session.");

        var mgr = new StoreManager(provider);
        var initialized = await mgr.IsInitializedAsync();

        Console.WriteLine($"Backend:      {provider.Name}");
        Console.WriteLine($"Store path:   {StoreManager.StorePath}");
        Console.WriteLine($"Initialized:  {initialized}");

        if (!initialized) return 0;
        await mgr.OpenAsync();
        Console.WriteLine($"Entry count:  {await mgr.CountAsync()}");

        return 0;
    });
});

// ── Helpers ────────────────────────────────────────────────────────────────
async Task<(StoreManager? Manager, int ExitCode)> OpenStoreAsync()
{
    var provider = await BackendFactory.CreateBestAvailableAsync()
                   ?? throw new InvalidOperationException(
                       "No platform secret-store backend available. " +
                       "Ensure you're on a supported OS with a desktop session.");

    var mgr = new StoreManager(provider);
    if (!await mgr.IsInitializedAsync())
    {
        Console.Error.WriteLine("Store not initialized. Run 'sstore init' first.");
        return (null, 1);
    }

    await mgr.OpenAsync();
    return (mgr, 0);
}

static async Task<int> RunCommandAsync(Func<Task<int>> action)
{
    try
    {
        return await action();
    }
    catch (SecretStoreAuthenticationException ex)
    {
        Console.Error.WriteLine($"Authentication failed: {ex.Message}");
        return 2;
    }
    catch (UnverifiedVaultEntryException ex)
    {
        Console.Error.WriteLine($"Error: {ex.Message}");
        return 1;
    }
    catch (InvalidOperationException ex)
    {
        Console.Error.WriteLine($"Error: {ex.Message}");
        return 1;
    }
}

return await root.Parse(args).InvokeAsync();
