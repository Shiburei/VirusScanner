namespace VirusScanner.Core;

public sealed class AppPaths(string root)
{
    public static AppPaths Default { get; } = new(AppContext.BaseDirectory);

    public string Root { get; } = Path.GetFullPath(root);
    public string Engines => Path.Combine(Root, "engines");
    public string Rules => Path.Combine(Root, "rules");
    public string Quarantine => Path.Combine(Root, "quarantine");
    public string Reports => Path.Combine(Root, "reports");
    public string Data => Path.Combine(Root, "data");
    public string Logs => Path.Combine(Data, "logs");
    public string Intel => Path.Combine(Data, "intel");

    public void EnsureCreated()
    {
        foreach (var d in new[] { Engines, Rules, Quarantine, Reports, Data, Logs, Intel })
            Directory.CreateDirectory(d);
    }
}
