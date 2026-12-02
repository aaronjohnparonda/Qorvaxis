using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using Qorvaxis.App.ViewModels;

namespace Qorvaxis.App;

public partial class MainWindow : Window
{
    private const int DwmUseImmersiveDarkMode = 20; // Windows 10 20H1+ / Windows 11
    private const int DwmCaptionColor = 35;         // Windows 11

    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
        SourceInitialized += (_, _) => ApplyDarkTitleBar();
    }

    private void OnClosing(object? sender, CancelEventArgs e) => (DataContext as MainViewModel)?.Shutdown();

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    /// <summary>Makes the Windows title bar dark to match the app. Ignored on older Windows.</summary>
    private void ApplyDarkTitleBar()
    {
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        int enabled = 1;
        int captionColor = 0x001C0E0A; // #0A0E1C written as 0x00BBGGRR
        _ = DwmSetWindowAttribute(hwnd, DwmUseImmersiveDarkMode, ref enabled, sizeof(int));
        _ = DwmSetWindowAttribute(hwnd, DwmCaptionColor, ref captionColor, sizeof(int));
    }
}
