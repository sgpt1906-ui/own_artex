using System;
using System.IO;
using Microsoft.Win32;

// No network, persistence, process injection or privilege modification.
public static class HarmlessFixture {
    public static int Main(string[] args) {
        if (args.Length != 2) return 2;
        Directory.CreateDirectory(args[0]);
        File.WriteAllText(Path.Combine(args[0], "observed.txt"), "ARTEX harmless fixture");
        using (RegistryKey key = Registry.CurrentUser.CreateSubKey(args[1])) {
            key.SetValue("Observed", "yes");
        }
        Console.WriteLine("ARTEX_FIXTURE_READY");
        return 0;
    }
}
