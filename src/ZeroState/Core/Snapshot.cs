using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ZeroState.UI;

namespace ZeroState.Core
{
    /// <summary>Captures pixel-accurate screenshots of SetupWindow and MainWindow for visual verification & docs.</summary>
    public static class Snapshot
    {
        public static async void Run(string outDir)
        {
            Directory.CreateDirectory(outDir);
            try
            {
                var setup = new SetupWindow { ShowInTaskbar = false };
                setup.Show();
                await Task.Delay(950);
                Capture(setup, Path.Combine(outDir, "setup-welcome.png"));

                setup.PreviewPage(1);
                await Task.Delay(400);
                Capture(setup, Path.Combine(outDir, "setup-options.png"));

                setup.PreviewPage(2, 0.64);
                await Task.Delay(400);
                Capture(setup, Path.Combine(outDir, "setup-installing.png"));

                setup.PreviewPage(3, 1.0);
                await Task.Delay(400);
                Capture(setup, Path.Combine(outDir, "setup-finish.png"));
                setup.Close();

                var main = new MainWindow { ShowInTaskbar = false };
                main.Show();
                await Task.Delay(4000); // allow live hardware + 5-stage Authenticode dry-run scan to finish
                Capture(main, Path.Combine(outDir, "app-home.png"));

                main.SelectTab("Games");
                await Task.Delay(350);
                Capture(main, Path.Combine(outDir, "app-games.png"));

                main.SelectTab("Optimizer");
                await Task.Delay(900);
                Capture(main, Path.Combine(outDir, "app-optimizer.png"));

                main.SelectTab("Diagnostics");
                await Task.Delay(1200);
                Capture(main, Path.Combine(outDir, "app-diagnostics.png"));

                main.SelectTab("Safety");
                await Task.Delay(500);
                Capture(main, Path.Combine(outDir, "app-safety.png"));

                main.SelectTab("Settings");
                await Task.Delay(350);
                Capture(main, Path.Combine(outDir, "app-settings.png"));

                main.Close();
            }
            catch (Exception ex)
            {
                Paths.WriteLog("snapshot error: " + ex);
            }
            finally
            {
                Application.Current.Shutdown();
            }
        }

        private static void Capture(Window w, string path)
        {
            w.UpdateLayout();
            var dpi = VisualTreeHelper.GetDpi(w);
            int pxW = (int)Math.Round(w.ActualWidth * dpi.DpiScaleX);
            int pxH = (int)Math.Round(w.ActualHeight * dpi.DpiScaleY);
            if (pxW <= 0 || pxH <= 0) return;

            var rtb = new RenderTargetBitmap(pxW, pxH, dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
            rtb.Render(w);
            var enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            using var fs = File.Create(path);
            enc.Save(fs);
        }
    }
}
