using Microsoft.Win32;
using System.Text.Json;

List<Dictionary<string, string>> findings = new();

void Add(string technique, string path, string value) {
    findings.Add(new() {
        ["technique"] = technique,
        ["path"] = path,
        ["value"] = value
    });
}

void ScanRegistryKey(string name, RegistryKey key, string subpath) {
    using var k = key.OpenSubKey(subpath);
    if (k == null) return;
    foreach (var v in k.GetValueNames()) {
        var val = k.GetValue(v)?.ToString() ?? "";
        Add(name, $"{k.Name}\{v}", val);
    }
}

ScanRegistryKey("Run", Registry.CurrentUser, "Software\Microsoft\Windows\CurrentVersion\Run");
ScanRegistryKey("Run", Registry.LocalMachine, "Software\Microsoft\Windows\CurrentVersion\Run");
ScanRegistryKey("RunOnce", Registry.CurrentUser, "Software\Microsoft\Windows\CurrentVersion\RunOnce");
ScanRegistryKey("RunOnce", Registry.LocalMachine, "Software\Microsoft\Windows\CurrentVersion\RunOnce");
ScanRegistryKey("Winlogon", Registry.LocalMachine, "Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
ScanRegistryKey("Services", Registry.LocalMachine, "System\CurrentControlSet\Services");

var tasksPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
if (Directory.Exists(tasksPath)) {
    foreach (var file in Directory.GetFiles(tasksPath)) {
        Add("StartupFolder", tasksPath, file);
    }
}

var sysTasks = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "Start Menu", "Programs", "StartUp");
if (Directory.Exists(sysTasks)) {
    foreach (var file in Directory.GetFiles(sysTasks)) {
        Add("StartupFolder", sysTasks, file);
    }
}

var options = new JsonSerializerOptions { WriteIndented = true };
Console.WriteLine(JsonSerializer.Serialize(findings, options));
