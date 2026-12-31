# Looks at a window, closes it, or drops a file in it. See windows.rs.
param([string]$Action, [string]$Target, [string]$File)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

if ($Action -eq "find") {
    $found = Get-Process | Where-Object { $_.MainWindowTitle -eq $Target }
    if ($found) { ($found | Select-Object -First 1).Id }
    exit 0
}

$process = Get-Process -Id $Target
if ($Action -eq "is-open") {
    if ($process.MainWindowHandle -ne 0) { "yes" } else { "no" }
    exit 0
}
if ($Action -eq "close") {
    if (-not $process.CloseMainWindow()) { throw "the window refuses" }
    exit 0
}

Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition @"
using System;
using System.Collections.Specialized;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

public static class Desktop
{
    [StructLayout(LayoutKind.Sequential)]
    struct Area { public int Left, Top, Right, Bottom; }

    [DllImport("user32.dll")]
    static extern bool GetWindowRect(IntPtr window, out Area area);
    [DllImport("user32.dll")]
    static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")]
    static extern bool SetWindowPos(
        IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll")]
    static extern void mouse_event(uint flags, int x, int y, uint data, UIntPtr extra);

    const uint ButtonDown = 2, ButtonUp = 4;
    // Neither moved nor resized.
    const uint SamePlace = 1 | 2;

    static Rectangle Place(IntPtr window)
    {
        Area area;
        SetProcessDPIAware();
        if (!GetWindowRect(window, out area)) throw new Exception("no window");
        return Rectangle.Intersect(
            Rectangle.FromLTRB(area.Left, area.Top, area.Right, area.Bottom),
            Screen.PrimaryScreen.Bounds);
    }

    public static void Look(IntPtr window, string file)
    {
        // Above the console of the tests.
        SetWindowPos(window, new IntPtr(-1), 0, 0, 0, 0, SamePlace);
        Rectangle place = Place(window);
        using (Bitmap image = new Bitmap(place.Width, place.Height))
        {
            using (Graphics graphics = Graphics.FromImage(image))
                graphics.CopyFromScreen(place.Location, Point.Empty, place.Size);
            image.Save(file, System.Drawing.Imaging.ImageFormat.Bmp);
        }
    }

    public static string Drop(IntPtr window, string file)
    {
        Rectangle place = Place(window);
        Point target = new Point(place.Left + place.Width / 2, place.Top + place.Height / 2);
        DragDropEffects result = DragDropEffects.None;
        Form form = new Form();
        form.FormBorderStyle = FormBorderStyle.None;
        form.StartPosition = FormStartPosition.Manual;
        form.Bounds = new Rectangle(0, 0, 60, 60);
        form.TopMost = true;
        form.MouseDown += delegate
        {
            StringCollection files = new StringCollection();
            files.Add(file);
            DataObject data = new DataObject();
            data.SetFileDropList(files);
            result = form.DoDragDrop(data, DragDropEffects.Copy);
            form.Close();
        };
        form.Shown += delegate
        {
            Thread hand = new Thread(delegate()
            {
                Thread.Sleep(500);
                Cursor.Position = new Point(30, 30);
                mouse_event(ButtonDown, 0, 0, 0, UIntPtr.Zero);
                Thread.Sleep(500);
                for (int i = 1; i <= 20; i++)
                {
                    Cursor.Position = new Point(
                        30 + (target.X - 30) * i / 20, 30 + (target.Y - 30) * i / 20);
                    Thread.Sleep(25);
                }
                Thread.Sleep(500);
                mouse_event(ButtonUp, 0, 0, 0, UIntPtr.Zero);
                Thread.Sleep(10000);
                // Nothing was taken.
                if (!form.IsDisposed) form.Invoke(new Action(form.Close));
            });
            hand.IsBackground = true;
            hand.Start();
        };
        Application.Run(form);
        return result.ToString();
    }
}
"@

$window = $process.MainWindowHandle
if ($Action -eq "look") {
    [Desktop]::Look($window, $File)
} elseif ($Action -eq "drop") {
    [Desktop]::Drop($window, $File)
} else {
    throw "unknown action"
}
