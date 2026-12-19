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
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmcpRound = 2;

    private static bool UseDwmRounding => Environment.OSVersion.Version.Build >= 22000;

    public static void ApplyRounded(Form form, int radius, Color border, Color? shadow = null)
    {
        form.FormBorderStyle = FormBorderStyle.None;
        if (UseDwmRounding)
        {
            // Windows 11：交给 DWM 做真正的抗锯齿圆角 + 系统投影 + 1px 描边。
            void ApplyCorners()
            {
                if (!form.IsHandleCreated)
                {
                    return;
                }
                try
                {
                    var preference = DwmcpRound;
                    _ = DwmSetWindowAttribute(form.Handle, DwmwaWindowCornerPreference,
                        ref preference, sizeof(int));
                    var colorRef = border.R | (border.G << 8) | (border.B << 16);
                    _ = DwmSetWindowAttribute(form.Handle, DwmwaBorderColor,
                        ref colorRef, sizeof(int));
                }
                catch (DllNotFoundException)
                {
                    ApplyRegionFallback(form, radius, border);
                }
                catch (EntryPointNotFoundException)
                {
                    ApplyRegionFallback(form, radius, border);
                }
            }
            form.HandleCreated += (_, _) => ApplyCorners();
            if (form.IsHandleCreated)
            {
                ApplyCorners();
            }
            return;
        }
        ApplyRegionFallback(form, radius, border);
    }

    private static void ApplyRegionFallback(Form form, int radius, Color border)
    {
        form.Paint += (_, e) =>
        {
            using var pen = new Pen(border);
            using var path = RoundedRect(
                new RectangleF(0.5f, 0.5f, form.Width - 1f, form.Height - 1f), radius);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.DrawPath(pen, path);
        };
        void UpdateRegion()
        {
            if (form.Width <= 0 || form.Height <= 0)
            {
                return;
            }
            var handle = CreateRoundRectRgn(0, 0, form.Width + 1, form.Height + 1,
                radius * 2, radius * 2);
            if (handle == IntPtr.Zero)
            {
                return;
            }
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
            if (e.Button != MouseButtons.Left)
            {
                return;
            }
            BeginDrag(form);
        };
    }

    public static void BeginDrag(Form form)
    {
        if (!form.IsHandleCreated)
        {
            return;
        }
        ReleaseCapture();
        SendMessage(form.Handle, WmNclButtonDown, HtCaption, 0);
    }

    private static GraphicsPath RoundedRect(RectangleF bounds, float radius)
    {
        var path = new GraphicsPath();
        var d = Math.Min(radius * 2f, Math.Min(bounds.Width, bounds.Height));
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(
        IntPtr hwnd, int attribute, ref int value, int size);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateRoundRectRgn(int left, int top, int right, int bottom, int width, int height);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr handle);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);
}