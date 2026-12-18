using System.Text;

namespace DreamAV.LogSystem;

public enum LogLevel
{
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Off = 5,
}

/// <summary>
/// 轻量结构化日志。
///
/// 设计取舍：不引第三方日志库。原因有两个——
/// 1. NativeAOT 下第三方日志库的反射/动态代理容易出问题，体积也大；
/// 2. 我们只需要「分级 + 落盘 + 线程安全」这几件事。
/// </summary>
public sealed class Logger
{
    private readonly object _gate = new();
    private readonly string? _filePath;
    private readonly TextWriter? _console;

    public LogLevel MinLevel { get; set; } = LogLevel.Info;
    public string Name { get; }

    public Logger(string name, LogLevel minLevel = LogLevel.Info, string? filePath = null, TextWriter? console = null)
    {
        Name = name;
        MinLevel = minLevel;
        _filePath = filePath;
        _console = console ?? Console.Error;
        if (!string.IsNullOrEmpty(_filePath))
        {
            var dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        }
    }

    public static Logger Null { get; } = new("null", LogLevel.Off, null, TextWriter.Null);

    private bool IsEnabled(LogLevel level) => level >= MinLevel && MinLevel != LogLevel.Off;

    public void Write(LogLevel level, string message, Exception? ex = null)
    {
        if (!IsEnabled(level)) return;
        var line = Format(level, message, ex);
        lock (_gate)
        {
            _console?.WriteLine(line);
            if (_filePath is not null)
            {
                try
                {
                    File.AppendAllText(_filePath, line + Environment.NewLine, Encoding.UTF8);
                }
                catch (IOException)
                {
                    // 日志写失败不能反过来让业务崩掉
                }
            }
        }
    }

    private string Format(LogLevel level, string message, Exception? ex)
    {
        var sb = new StringBuilder(160);
        sb.Append(DateTime.Now.ToString("HH:mm:ss.fff")).Append(' ');
        sb.Append(level switch
        {
            LogLevel.Trace => "TRACE",
            LogLevel.Debug => "DEBUG",
            LogLevel.Info => "INFO ",
            LogLevel.Warn => "WARN ",
            LogLevel.Error => "ERROR",
            _ => "-----",
        });
        sb.Append(' ').Append('[').Append(Name).Append("] ").Append(message);
        if (ex is not null) sb.Append(" | ").Append(ex.GetType().Name).Append(": ").Append(ex.Message);
        return sb.ToString();
    }

    public void Trace(string m) => Write(LogLevel.Trace, m);
    public void Debug(string m) => Write(LogLevel.Debug, m);
    public void Info(string m) => Write(LogLevel.Info, m);
    public void Warn(string m, Exception? ex = null) => Write(LogLevel.Warn, m, ex);
    public void Error(string m, Exception? ex = null) => Write(LogLevel.Error, m, ex);

    public Logger For(string scope) => new($"{Name}/{scope}", MinLevel, _filePath, _console);
}

/// <summary>全局日志工厂，避免各处各自 new。</summary>
public static class Logs
{
    public static LogLevel DefaultLevel { get; set; } = LogLevel.Info;
    public static string? LogFile { get; set; }
    public static LogLevel ConsoleLevel { get; set; } = LogLevel.Warn;

    public static Logger Create(string name) => new(name, DefaultLevel, LogFile);
}
