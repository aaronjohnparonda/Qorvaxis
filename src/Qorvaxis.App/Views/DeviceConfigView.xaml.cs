using System.Windows;
using System.Windows.Controls;
using Qorvaxis.App.ViewModels;

namespace Qorvaxis.App.Views;

public partial class DeviceConfigView : UserControl
{
    public DeviceConfigView()
    {
        InitializeComponent();
    }

    private DeviceConfigViewModel? ViewModel => DataContext as DeviceConfigViewModel;

    // PasswordBox deliberately doesn't support data binding (so passwords don't sit in
    // bindable strings longer than needed), so the value is handed over here.
    private void OnPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not null)
        {
            ViewModel.EditPassword = PasswordInput.Password;
        }
    }

    private void OnEnableChanged(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not null)
        {
            ViewModel.EditEnableSecret = EnableInput.Password;
        }
    }

    private void OnEditorVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        PasswordInput.Clear();
        EnableInput.Clear();
    }
}
