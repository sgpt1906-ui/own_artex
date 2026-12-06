// Fixed repository-owned Windows GUI smoke fixture. No network, submitted
// executable path, arbitrary command, credential or controller connection.
using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

internal static class OwnedWindowsFixture {
    [STAThread]
    private static int Main(string[] args) {
        if (args.Length > 1) return 2;
        string root = args.Length == 0 ? AppDomain.CurrentDomain.BaseDirectory : Path.GetFullPath(args[0]);
        if (!Directory.Exists(root)) return 2;
        Application.EnableVisualStyles();
        using (Form form = new Form()) {
            form.Text = "ARTEX repository-owned harmless fixture";
            form.ClientSize = new Size(640, 360);
            form.StartPosition = FormStartPosition.CenterScreen;
            Label label = new Label(); label.AutoSize = true;
            label.Location = new Point(32, 48); label.Font = new Font(FontFamily.GenericSansSerif, 18);
            label.Text = "ARTEX owned fixture: 0"; form.Controls.Add(label);
            int count = 0;
            using (Timer timer = new Timer()) {
                timer.Interval = 1000;
                timer.Tick += delegate {
                    try {
                        count++; Console.WriteLine("counter=" + count); label.Text = "ARTEX owned fixture: " + count; form.Refresh();
                        File.AppendAllText(Path.Combine(root, "events.log"), "counter=" + count + "\n");
                        if (count == 2 || count == 4) {
                            // These pixels come from the disposable runner's desktop,
                            // not from loading/rendering a submitted image or binary.
                            Rectangle bounds = Screen.PrimaryScreen.Bounds;
                            if (bounds.Width < 1 || bounds.Height < 1 || bounds.Width > 8192 || bounds.Height > 8192)
                                throw new InvalidOperationException("Desktop dimensions outside fixture policy");
                            using (Bitmap image = new Bitmap(bounds.Width, bounds.Height)) {
                                using (Graphics graphics = Graphics.FromImage(image))
                                    graphics.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size);
                                image.Save(Path.Combine(root, "desktop-" + count + ".png"), System.Drawing.Imaging.ImageFormat.Png);
                            }
                        }
                        if (count == 5) { timer.Stop(); form.Close(); }
                    } catch { Environment.ExitCode = 3; timer.Stop(); form.Close(); }
                };
                form.Shown += delegate { timer.Start(); };
                Application.Run(form);
            }
        }
        return Environment.ExitCode;
    }
}
