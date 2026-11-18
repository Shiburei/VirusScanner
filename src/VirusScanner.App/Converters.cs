using System.Globalization;
using System.Windows;
using System.Windows.Data;
using VirusScanner.Core;
using VirusScanner.Core.Analysis;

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
    public object Convert(object? value, Type t, object? p, CultureInfo c) => value switch
    {
        Verdict.Malicious => Application.Current.Resources["MaliciousBrush"],
        Verdict.Suspicious => Application.Current.Resources["SuspiciousBrush"],
        _ => Application.Current.Resources["CleanBrush"],
    };
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class VerdictTextConverter : IValueConverter
{
    public object Convert(object? value, Type t, object? p, CultureInfo c) => value is Verdict v ? FileAnalyzer.VerdictText(v) : "";
    public object ConvertBack(object? value, Type t, object? p, CultureInfo c) => throw new NotSupportedException();
}
