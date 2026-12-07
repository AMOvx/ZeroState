using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shell;
using ZeroState.Core;

namespace ZeroState.UI
{
    /// <summary>Branded dark uninstaller launched via Apps &amp; features ("ZeroState.exe --uninstall").</summary>
    public sealed class UninstallWindow : Window
    {
        public UninstallWindow()
        {
            Title = "Uninstall ZeroState";
            Width = 540;
            Height = 420;
            WindowStyle = WindowStyle.None;
            ResizeMode = ResizeMode.NoResize;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = (Brush)FindResource("Bg");
            Foreground = (Brush)FindResource("Text");

            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 40,
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = new Thickness(0)
            });

            var root = new Grid();
            root.Children.Add(new ZeroWaveField { Lines = 10, Intensity = 0.65 });

            var sp = new StackPanel { Margin = new Thickness(40, 34, 40, 30) };
            sp.Children.Add(new ZeroLogoMark { Width = 80, Height = 80, HorizontalAlignment = HorizontalAlignment.Left });
            sp.Children.Add(new TextBlock
            {
                Text = "Uninstall ZeroState?",
                Style = (Style)FindResource("H1"),
                FontSize = 26,
                Margin = new Thickness(0, 18, 0, 6)
            });

            var status = new TextBlock
            {
                Style = (Style)FindResource("MutedT"),
                Text = "Your Windows power plan, services, and network settings are restored to your exact pre-install baseline before any files are removed."
            };
            sp.Children.Add(status);

            var keepProfiles = new CheckBox
            {
                Style = (Style)FindResource("Switch"),
                IsChecked = true,
                Margin = new Thickness(0, 22, 0, 0),
                Content = new StackPanel
                {
                    Children =
                    {
                        new TextBlock { Text = "Keep my game profiles & XML backups", FontWeight = FontWeights.SemiBold },
                        new TextBlock { Style = (Style)FindResource("MutedT"), Text = @"Preserves C:\ProgramData\ZeroState\ for future reinstalls." }
                    }
                }
            };
            sp.Children.Add(keepProfiles);

            var row = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(0, 30, 0, 0)
            };
            var cancel = new Button { Content = "Keep it", Style = (Style)FindResource("Ghost"), Margin = new Thickness(0, 0, 12, 0) };
            var go = new Button { Content = "Uninstall", Style = (Style)FindResource("Danger") };

            cancel.Click += (_, _) => Close();
            go.Click += async (_, _) =>
            {
                go.IsEnabled = cancel.IsEnabled = keepProfiles.IsEnabled = false;
                status.Text = "Restoring Windows baseline, removing service & boot guard…";
                try
                {
                    await Installer.UninstallAsync(keepProfiles.IsChecked == true);
                    status.Text = "ZeroState has been cleanly removed and your baseline was restored.";
                }
                catch (Exception ex)
                {
                    status.Text = "Uninstall encountered an issue: " + ex.Message;
                }
                cancel.Content = "Close";
                cancel.IsEnabled = true;
            };

            row.Children.Add(cancel);
            row.Children.Add(go);
            sp.Children.Add(row);

            root.Children.Add(sp);
            Content = new Border
            {
                BorderBrush = (Brush)FindResource("Line"),
                BorderThickness = new Thickness(1),
                Child = root
            };
        }
    }
}
