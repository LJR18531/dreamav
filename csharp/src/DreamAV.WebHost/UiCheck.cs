using System.Text.Json;
using Microsoft.Web.WebView2.Core;

namespace DreamAV.WebHost;

// Opt-in packaged smoke test. No debug port, session tokens, raw JS errors,
// protection actions or synthetic engine results in the report.
internal static class UiCheck
{
    public static Task ObserveAsync(CoreWebView2 core) => core.AddScriptToExecuteOnDocumentCreatedAsync("""
        window.__uiErrors = 0;
        addEventListener('error', () => ++window.__uiErrors, true);
        addEventListener('unhandledrejection', () => ++window.__uiErrors);
        """);

    private static async Task<bool> WaitAsync(CoreWebView2 core, string test, int seconds)
    {
        var timer = System.Diagnostics.Stopwatch.StartNew();
        while (timer.Elapsed.TotalSeconds < seconds)
        {
            if (await core.ExecuteScriptAsync($"Boolean({test})") == "true") return true;
            await Task.Delay(120);
        }
        return false;
    }

    public static async Task<int> RunAsync(CoreWebView2 core, Func<int> activations)
    {
        if (!Uri.TryCreate(core.Source, UriKind.Absolute, out var uri) || !uri.IsLoopback || uri.Scheme != "http") return 10;
        var directory = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "..", "ui-check")).FullName;
        var ready = await WaitAsync(core, "document.documentElement.dataset.ready === 'true'", 75);
        await Task.Delay(600);
        var summary = await core.ExecuteScriptAsync("""
            (() => {
              const s = window.DreamAVBridge.state, a = s.status || {}, q = x => document.querySelector(x);
              const box = x => q(x).getBoundingClientRect();
              return { connected: !!(s.connected && a.ok), version: a.version, elevated: a.admin?.elevated,
                userDesktop: a.user_desktop, modelText: q('#model-state').textContent,
                nativeControls: q('#browser-exit').hidden && q('#onboarding-install').hidden,
                models: a.models, engines: (a.engines || []).map(e => ({name:e.display, loaded:e.loaded, status:e.status})),
                yaraRules: (a.engines || []).find(e => e.key === 'motif')?.detail?.yara_rules || 0,
                knn: (a.notes || []).some(x => x.startsWith('检索增强：')),
                openset: (a.notes || []).some(x => x.startsWith('开集门控已加载')),
                styles: document.querySelectorAll('style[data-asset]').length,
                scripts: document.querySelectorAll('script[data-asset]').length,
                home: box('.rail').width > 0 && box('.rail').width < 220 && box('#start-scan').width > 0 &&
                      box('#start-scan').top < innerHeight && box('.rail .icon').width < 80 &&
                      document.documentElement.scrollHeight <= innerHeight + 3 && !s.panel &&
                      !q('#side-panel').classList.contains('is-open') && q('#setup-wizard').hidden,
                width: innerWidth, height: innerHeight, summary: q('#foot-status').textContent };
            })()
            """);
        using var status = JsonDocument.Parse(summary);
        var fields = status.RootElement;
        using (var image = File.Create(Path.Combine(directory, "home.png")))
            await core.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, image);
        await core.ExecuteScriptAsync("document.querySelector('.rail [data-workspace=toolbox]').click()");
        var toolbox = await WaitAsync(core, "document.body.dataset.panel === 'toolbox' && !document.querySelector('[data-view=toolbox]').hidden", 3);
        await core.ExecuteScriptAsync("document.querySelector('.rail [data-workspace=scan]').click(); document.querySelector('#engine-detail-btn').click()");
        var engines = await WaitAsync(core, "document.body.dataset.panel === 'engines' && document.querySelectorAll('#engine-list .engine-row').length > 0", 3);
        await core.ExecuteScriptAsync("document.querySelector('.rail [data-workspace=scan]').click()");
        var back = await WaitAsync(core, "!window.DreamAVBridge.state.panel && !document.body.classList.contains('panel-open')", 3);
        var errors = await core.ExecuteScriptAsync("window.__uiErrors");
        var ok = ready && fields.GetProperty("connected").GetBoolean() && fields.GetProperty("home").GetBoolean()
                 && fields.GetProperty("engines").EnumerateArray().Any(e => e.GetProperty("loaded").GetBoolean())
                 && toolbox && engines && back && errors == "0";
        File.WriteAllText(Path.Combine(directory, "result.json"), JsonSerializer.Serialize(new {
            ok, ready, fields, toolbox, engines, back, errors, activations = activations(),
            runtime = Environment.Version.ToString(), webview = core.Environment.BrowserVersionString,
        }, new JsonSerializerOptions { WriteIndented = true }));
        return ok ? 0 : 11;
    }
}
