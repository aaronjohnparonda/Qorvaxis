using System.Windows;
using System.Windows.Threading;

namespace Qorvaxis.App;

public partial class App : Application
{
    public App()
    {
        // Show unexpected errors instead of closing silently, so they can be reported and fixed.
        DispatcherUnhandledException += OnUnhandledException;
    }

    private static void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(
            $"Something went wrong:\n\n{e.Exception.Message}\n\n{e.Exception.GetType().Name}",
            "Qorvaxis",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }
}
