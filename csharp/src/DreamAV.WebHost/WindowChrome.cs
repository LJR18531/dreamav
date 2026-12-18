using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>统一的圆角、阴影和自绘边框，供原生弹窗使用。</summary>
internal static class WindowChrome
{
    private const int WmNclButtonDown = 0x00A1;
    private const int HtCaption = 0x0002;

    public static void ApplyRounded(Form form, int radius, Color border, Color? shadow = null)
    {
        form.FormBorderStyle = FormBorderStyle.None;
        form.Paint += (_, e) =>
        {
            using var pen = new Pen(border);
            using var path = RoundedRect(new Rectangle(0, 0, form.Width - 1, form.Height - 1), radius);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.DrawPath(pen, path);
        };
        void UpdateRegion()
        {
            if (form.Width <= 0 || form.Height <= 0) return;
            var handle = CreateRoundRectRgn(0, 0, form.Width + 1, form.Height + 1, radius, radius);
            if (handle == IntPtr.Zero) return;
            var region = Region.FromHrgn(handle);
            DeleteObject(handle);
            form.Region = region;
        }
        form.HandleCreated += (_, _) => UpdateRegion();
        form.Resize += (_, _) => UpdateRegion();
    }

    public static void EnableDrag(Control control, Form form)
    {
        control.MouseDown += (_, e) =>
        {
            if (e.Button != MouseButtons.Left) return;
            ReleaseCapture();
            SendMessage(form.Handle, WmNclButtonDown, HtCaption, 0);
        };
    }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        var path = new GraphicsPath();
        var d = radius * 2;
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateRoundRectRgn(int left, int top, int right, int bottom, int width, int height);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr handle);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);
}
