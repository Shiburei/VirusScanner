using System.Globalization;
using System.Windows;
using System.Windows.Data;
using VirusScanner.Core;
using VirusScanner.Core.Analysis;
using VirusScanner.Core.Reports;

namespace VirusScanner.App;

public sealed class NullToCollapsedConverter : IValueConverter
{
    public object Convert(object? value, Type t, object? p, CultureInfo c) =>
        value is null || value is string { Length: 0 } || value is System.Collections.ICollection { Count: 0 } ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object? value, Type t, object? p, CultureInfo c) => value is not true;
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => value is not true;
}

public sealed class VerdictBrushConverter : IValueConverter
{
    public object Convert(object? value, Type t, object? p, CultureInfo c) => (value is FileReport { IsIncomplete: false } r ? r.Verdict : value) switch
    {
        Verdict.Malicious => Application.Current.Resources["MaliciousBrush"],
        Verdict.Suspicious or FileReport { IsIncomplete: true } => Application.Current.Resources["SuspiciousBrush"],
        _ => Application.Current.Resources["CleanBrush"],
    };
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class VerdictTextConverter : IValueConverter
{
    public object Convert(object? value, Type t, object? p, CultureInfo c) => value switch { Verdict v => FileAnalyzer.VerdictText(v), FileReport r => FileAnalyzer.VerdictText(r), _ => "" };
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class LabelConverter : IValueConverter
{
    public object Convert(object? value, Type t, object? p, CultureInfo c) => Labels.Text(value);
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
}

/// <summary>The file name of a path, or its folder with parameter "dir". Outside scanners also report registry keys, which are shown whole.</summary>
public sealed class PathPartConverter : IValueConverter
{
    public object? Convert(object? value, Type t, object? p, CultureInfo c)
    {
        var isFile = value is string s && System.IO.Path.IsPathFullyQualified(s) && System.IO.Path.GetFileName(s).Length > 0;
        return p is "dir" ? isFile ? System.IO.Path.GetDirectoryName((string)value!) : null : isFile ? System.IO.Path.GetFileName((string)value!) : value;
    }
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
}
