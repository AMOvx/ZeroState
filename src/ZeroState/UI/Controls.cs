using System;
using System.Windows;
using System.Windows.Media;

namespace ZeroState.UI
{
    /// <summary>
    /// Base for live vector controls. Automatically suspends rendering whenever invisible or
    /// when the host window is minimized so idle overhead drops cleanly to 0%.
    /// </summary>
    public abstract class AnimatedElement : FrameworkElement
    {
        protected double T;
        private readonly DateTime _t0 = DateTime.UtcNow;
        private DateTime _lastFrameUtc = DateTime.MinValue;
        private bool _subscribed;
        private Window? _host;

        /// <summary>Minimum interval between visual redraws (~24 FPS) so 144Hz/240Hz gaming panels stay under 1% CPU.</summary>
        private static readonly TimeSpan FrameInterval = TimeSpan.FromMilliseconds(42);

        protected virtual bool ShouldAnimate => true;

        protected AnimatedElement()
        {
            IsVisibleChanged += (_, _) => UpdateSubscription();
            Loaded += (_, _) =>
            {
                _host = Window.GetWindow(this);
                if (_host != null)
                {
                    _host.StateChanged += Host_StateChanged;
                    _host.Activated += Host_StateChanged;
                    _host.Deactivated += Host_StateChanged;
                }
                UpdateSubscription();
            };
            Unloaded += (_, _) =>
            {
                if (_host != null)
                {
                    _host.StateChanged -= Host_StateChanged;
                    _host.Activated -= Host_StateChanged;
                    _host.Deactivated -= Host_StateChanged;
                }
                StopRendering();
            };
        }

        private void Host_StateChanged(object? sender, EventArgs e) => UpdateSubscription();

        private void UpdateSubscription()
        {
            bool hostActive = _host == null || (_host.WindowState != WindowState.Minimized && _host.IsActive);
            bool active = ShouldAnimate && IsVisible && hostActive;
            if (active && !_subscribed)
            {
                CompositionTarget.Rendering += Tick;
                _subscribed = true;
            }
            else if (!active && _subscribed)
            {
                StopRendering();
            }
        }

        public void StopRendering()
        {
            if (_subscribed)
            {
                CompositionTarget.Rendering -= Tick;
                _subscribed = false;
            }
        }

        private void Tick(object? sender, EventArgs e)
        {
            var now = DateTime.UtcNow;
            if (now - _lastFrameUtc < FrameInterval) return;
            _lastFrameUtc = now;
            T = (now - _t0).TotalSeconds;
            InvalidateVisual();
        }

        protected static Brush B(string hex)
        {
            var b = (SolidColorBrush)new BrushConverter().ConvertFrom(hex)!;
            b.Freeze();
            return b;
        }

        protected static Pen P(Color c, double w)
        {
            var p = new Pen(new SolidColorBrush(c), w)
            {
                StartLineCap = PenLineCap.Round,
                EndLineCap = PenLineCap.Round,
                LineJoin = PenLineJoin.Round
            };
            p.Freeze();
            return p;
        }
    }

    /// <summary>
    /// The ZeroState mark ("The Zero Horizon"): exact vector counterpart of assets/logo.svg.
    /// Three concentric architectural Zero arches framing an incoming signal wave that collapses
    /// through the floating center node into a mathematically flat Zero horizon.
    /// Set ZeroProgress (0..1) during install to collapse the incoming wave smoothly to 0.0!
    /// </summary>
    public sealed class ZeroLogoMark : AnimatedElement
    {
        private static readonly (double Rx, double Ry, double Sw, double Op, double GapDeg)[] Shells =
        {
            (68.0,  114.0, 15.0, 1.00, 25.0),
            (103.0, 152.0, 13.0, 0.56, 23.0),
            (138.0, 190.0, 11.0, 0.26, 21.5),
        };

        public bool Tile { get; set; } = true;
        public bool Pulse { get; set; } = true;
        protected override bool ShouldAnimate => Pulse;

        /// <summary>0 = live incoming wave on left; 1 = fully collapsed to dead-flat ZeroState.</summary>
        public double ZeroProgress { get; set; }

        protected override void OnRender(DrawingContext dc)
        {
            double size = Math.Min(ActualWidth, ActualHeight);
            if (size <= 0) return;
            double k = size / 512.0;
            double ox = (ActualWidth - size) / 2.0;
            double oy = (ActualHeight - size) / 2.0;
            double cx = ox + 256.0 * k;
            double cy = oy + 256.0 * k;

            if (Tile)
            {
                dc.DrawRoundedRectangle(
                    Brushes.Black,
                    new Pen(B("#1D2127"), Math.Max(1.0, 6.0 * k)),
                    new Rect(ox + 3 * k, oy + 3 * k, size - 6 * k, size - 6 * k),
                    109 * k, 109 * k);
            }

            double z = Math.Clamp(ZeroProgress, 0.0, 1.0);

            // 1. Concentric Zero arches (outer to inner)
            for (int idx = Shells.Length - 1; idx >= 0; idx--)
            {
                var (rx, ry, sw, baseOp, gapDeg) = Shells[idx];
                double breathe = Pulse ? (0.72 + 0.28 * (0.5 + 0.5 * Math.Sin(T * 1.9 - idx * 0.9))) : 1.0;
                double op = baseOp * (Pulse ? (breathe * (1.0 - z) + z) : 1.0);
                byte a = (byte)(255 * Math.Clamp(op, 0.0, 1.0));
                var pen = P(Color.FromArgb(a, 255, 255, 255), Math.Max(1.0, sw * k));

                DrawArch(dc, pen, cx, cy, rx * k, ry * k, gapDeg, true);
                DrawArch(dc, pen, cx, cy, rx * k, ry * k, gapDeg, false);
            }

            // 2. Left incoming signal wave (collapses cleanly to 0.0 amplitude as ZeroProgress -> 1)
            double waveAmp = 32.0 * (1.0 - z) * k;
            double phase = Pulse ? T * 3.2 : 0.0;
            var leftGeo = new StreamGeometry();
            using (var g = leftGeo.Open())
            {
                const int steps = 48;
                for (int i = 0; i <= steps; i++)
                {
                    double t = i / (double)steps;
                    double x = ox + (76.0 + t * (224.0 - 76.0)) * k;
                    double env = Math.Sin(Math.PI * Math.Min(1.0, t * 1.15)) * Math.Pow(1.0 - t, 1.35);
                    double y = cy - waveAmp * env * Math.Sin(t * 2.55 * Math.PI - phase);
                    if (i == 0) g.BeginFigure(new Point(x, y), false, false);
                    else g.LineTo(new Point(x, y), true, true);
                }
            }
            leftGeo.Freeze();
            var horizonPen = P(Colors.White, Math.Max(1.0, 13.0 * k));
            dc.DrawGeometry(null, horizonPen, leftGeo);

            // 3. Right dead-flat Zero horizon line
            dc.DrawLine(horizonPen, new Point(ox + 288.0 * k, cy), new Point(ox + 436.0 * k, cy));

            // 4. Center floating Zero node (subtly tints toward Cryo-Mint at ZeroProgress -> 1)
            byte r = (byte)(255 - (255 - 46) * z * 0.85);
            byte gr = (byte)(255 - (255 - 242) * z * 0.85);
            byte bl = (byte)(255 - (255 - 200) * z * 0.85);
            var dotBrush = new SolidColorBrush(Color.FromRgb(r, gr, bl));
            dotBrush.Freeze();
            dc.DrawEllipse(dotBrush, null, new Point(cx, cy), Math.Max(1.2, 13.5 * k), Math.Max(1.2, 13.5 * k));
        }

        private static void DrawArch(DrawingContext dc, Pen pen, double cx, double cy, double rx, double ry, double gapDeg, bool top)
        {
            double hStr = Math.Max(0.0, ry - rx);
            double gapY = ry * Math.Sin(gapDeg * Math.PI / 180.0);
            double sign = top ? -1.0 : 1.0;

            var geo = new StreamGeometry();
            using (var g = geo.Open())
            {
                bool started = false;
                void Emit(double x, double y)
                {
                    if (!started) { g.BeginFigure(new Point(x, y), false, false); started = true; }
                    else g.LineTo(new Point(x, y), true, true);
                }

                double capStart;
                if (gapY < hStr)
                {
                    Emit(cx + rx, cy + sign * gapY);
                    Emit(cx + rx, cy + sign * hStr);
                    capStart = 0.0;
                }
                else
                {
                    capStart = Math.Asin(Math.Min(0.98, (gapY - hStr) / rx));
                }

                const int segs = 36;
                for (int i = 0; i <= segs; i++)
                {
                    double a = capStart + (Math.PI - 2.0 * capStart) * i / segs;
                    Emit(cx + rx * Math.Cos(a), cy + sign * (hStr + rx * Math.Sin(a)));
                }

                if (gapY < hStr)
                {
                    Emit(cx - rx, cy + sign * gapY);
                }
            }
            geo.Freeze();
            dc.DrawGeometry(null, pen, geo);
        }
    }

    /// <summary>
    /// Subtle obsidian background of thin travelling wave lines that react gently to the cursor
    /// and collapse smoothly into dead-flat ZeroState stillness as ZeroProgress approaches 1.0.
    /// </summary>
    public sealed class ZeroWaveField : AnimatedElement
    {
        private Point _mouse = new(-1000, -1000);
        public int Lines { get; set; } = 16;
        public double Intensity { get; set; } = 1.0;

        /// <summary>0 = living waves; 1 = completely flattened to absolute ZeroState horizon lines.</summary>
        public double ZeroProgress { get; set; }

        public ZeroWaveField()
        {
            IsHitTestVisible = false;
            Loaded += (_, _) =>
            {
                var w = Window.GetWindow(this);
                if (w != null) w.MouseMove += (_, e) => _mouse = e.GetPosition(this);
            };
        }

        protected override void OnRender(DrawingContext dc)
        {
            double W = ActualWidth, H = ActualHeight;
            if (W <= 0 || H <= 0) return;

            double z = Math.Clamp(ZeroProgress, 0.0, 1.0);
            double damp = Math.Pow(1.0 - z, 1.5);

            for (int l = 0; l < Lines; l++)
            {
                double y0 = H * (l + 1) / (Lines + 1);
                double ph = l * 0.72;
                var geo = new StreamGeometry();
                using (var ctx = geo.Open())
                {
                    for (int i = 0; i <= 84; i++)
                    {
                        double u = i / 84.0;
                        double x = W * u;
                        double dx = x - _mouse.X, dy = y0 - _mouse.Y;
                        double near = Math.Exp(-(dx * dx + dy * dy) / (2.0 * 145.0 * 145.0));
                        double amp = (6.0 + 24.0 * near) * Intensity * damp * (0.62 + 0.38 * Math.Sin(T * 0.65 + l));
                        double y = y0 + amp * Math.Sin(u * 9.0 + T * 1.35 + ph) * Math.Sin(u * Math.PI);
                        if (i == 0) ctx.BeginFigure(new Point(x, y), false, false);
                        else ctx.LineTo(new Point(x, y), true, false);
                    }
                }
                geo.Freeze();

                bool isCenter = l == Lines / 2;
                byte a = (byte)(10 + 20 * (0.5 + 0.5 * Math.Sin(T * 0.8 + l * 0.5)));
                if (isCenter && z > 0.15)
                {
                    byte mintA = (byte)Math.Min(110, a + 65 * z);
                    dc.DrawGeometry(null, P(Color.FromArgb(mintA, 46, 242, 200), 1.35), geo);
                }
                else
                {
                    dc.DrawGeometry(null, P(Color.FromArgb(a, 255, 255, 255), 1.1), geo);
                }
            }
        }
    }

    /// <summary>
    /// Signature installer progress waveform: turbulent silver bars on the right collapse
    /// into a razor-flat glowing Cryo-Mint ZeroState horizon line as installation sweeps 0% -> 100%.
    /// </summary>
    public sealed class ZeroWaveProgress : AnimatedElement
    {
        public double Value { get; set; }
        public bool Busy { get; set; } = true;

        protected override void OnRender(DrawingContext dc)
        {
            double W = ActualWidth, H = ActualHeight, mid = H / 2.0;
            if (W <= 0 || H <= 0) return;

            double v = Math.Clamp(Value, 0.0, 1.0);
            double cut = W * v;
            int bars = Math.Max(1, (int)(W / 6.0));

            // Glowing Cryo-Mint flattened Zero horizon line behind the sweep cursor
            if (cut > 2.0)
            {
                dc.DrawLine(P(Color.FromArgb(65, 46, 242, 200), 8.0), new Point(0, mid), new Point(cut, mid));
                dc.DrawLine(P(Color.FromArgb(255, 46, 242, 200), 2.4), new Point(0, mid), new Point(cut, mid));
            }

            for (int i = 0; i < bars; i++)
            {
                double x = i * 6.0 + 3.0;
                double distFromCut = (x - cut) / 48.0; // smooth transition zone right at the cursor
                double chaos = Math.Clamp(distFromCut, 0.0, 1.0);

                if (chaos <= 0.001)
                {
                    // Completely flattened into the ZeroState line: tiny crisp tick marks on baseline
                    var dotBrush = new SolidColorBrush(Color.FromArgb(140, 46, 242, 200));
                    dotBrush.Freeze();
                    dc.DrawRoundedRectangle(dotBrush, null, new Rect(x - 1.2, mid - 1.6, 2.4, 3.2), 1.2, 1.2);
                }
                else
                {
                    double env = 0.25 + 0.75 * Math.Abs(
                        Math.Sin(i * 0.37 + T * (Busy ? 3.2 : 0.4)) *
                        Math.Sin(i * 0.13 + T * 1.4));
                    double h = Math.Max(3.0, env * (H * 0.86) * chaos);
                    bool transition = chaos < 0.85;
                    var col = transition
                        ? Color.FromArgb((byte)(140 + 115 * (1.0 - chaos)), 46, 242, 200)
                        : Color.FromArgb(54, 255, 255, 255);
                    var br = new SolidColorBrush(col);
                    br.Freeze();
                    dc.DrawRoundedRectangle(br, null, new Rect(x - 1.5, mid - h / 2.0, 3.0, h), 1.5, 1.5);
                }
            }

            // Razor-sharp active cursor dot at the exact wave-to-zero collapse point
            if (cut > 2.0 && cut < W - 2.0)
            {
                var halo = new SolidColorBrush(Color.FromArgb(90, 46, 242, 200));
                halo.Freeze();
                dc.DrawEllipse(halo, null, new Point(cut, mid), 9.0, 9.0);
                dc.DrawEllipse(Brushes.White, null, new Point(cut, mid), 4.0, 4.0);
            }
        }
    }
}
