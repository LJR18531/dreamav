using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>原生弹窗的轻量过渡：淡入、上滑、淡出。避免在 WebView2 页面里伪造原生弹窗。</summary>
internal static class WindowAnimations
{
    private const int FrameMs = 15;

    public static void SlideFadeIn(Form form, int durationMs = 220, int offsetY = 12)
    {
        var target = form.Location;
        form.Opacity = 0;
        form.Location = new Point(target.X, target.Y + offsetY);
        form.Show();
        form.BringToFront();
        var watch = Stopwatch.StartNew();
        var timer = new System.Windows.Forms.Timer { Interval = FrameMs };
        timer.Tick += (_, _) =>
        {
            var progress = Math.Min(1d, watch.Elapsed.TotalMilliseconds / durationMs);
            var eased = 1 - Math.Pow(1 - progress, 3);
            form.Opacity = eased;
            form.Location = new Point(target.X, target.Y + (int)Math.Round(offsetY * (1 - eased)));
            if (progress < 1d) return;
            timer.Stop();
            timer.Dispose();
            form.Opacity = 1;
            form.Location = target;
        };
        timer.Start();
    }

    public static void FadeIn(Form form, int durationMs = 180, int offsetY = 8)
    {
        var target = form.Location;
        form.Opacity = 0;
        if (offsetY != 0)
        {
            form.Location = new Point(target.X, target.Y + offsetY);
        }
        form.Show();
        form.BringToFront();
        AnimateOpacity(form, 0, 1, durationMs,
            progress =>
            {
                if (offsetY == 0) return;
                var eased = 1 - Math.Pow(1 - progress, 3);
                form.Location = new Point(target.X, target.Y + (int)Math.Round(offsetY * (1 - eased)));
            },
            () =>
            {
                form.Opacity = 1;
                form.Location = target;
            });
    }

    /// <summary>用于 ShowDialog：调用方负责 ShowDialog，Shown 时再启动淡入。</summary>
    public static void FadeInOnShown(Form form, int durationMs = 180)
    {
        form.Opacity = 0;
        form.Shown += (_, _) => AnimateOpacity(form, 0, 1, durationMs, null, () => form.Opacity = 1);
    }

    public static void FadeOut(Form form, Action? after = null, int durationMs = 150)
    {
        if (form.IsDisposed || !form.Visible)
        {
            after?.Invoke();
            return;
        }
        AnimateOpacity(form, form.Opacity, 0, durationMs, null, () =>
        {
            if (!form.IsDisposed) form.Close();
            after?.Invoke();
        });
    }

    private static void AnimateOpacity(Form form, double from, double to, int durationMs,
                                       Action<double>? frame = null, Action? done = null)
    {
        var watch = Stopwatch.StartNew();
        var timer = new System.Windows.Forms.Timer { Interval = FrameMs };
        timer.Tick += (_, _) =>
        {
            var progress = Math.Min(1d, watch.Elapsed.TotalMilliseconds / durationMs);
            var eased = 1 - Math.Pow(1 - progress, 3);
            if (!form.IsDisposed)
            {
                form.Opacity = Math.Max(0, Math.Min(1, from + (to - from) * eased));
                frame?.Invoke(progress);
            }
            if (progress < 1d) return;
            timer.Stop();
            timer.Dispose();
            done?.Invoke();
        };
        timer.Start();
    }
}
