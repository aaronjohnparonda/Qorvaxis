using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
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

    private void OnPassphraseChanged(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not null)
        {
            ViewModel.EditKeyPassphrase = PassphraseInput.Password;
        }
    }

    // Opens the user's .ssh folder, where ssh-keygen saves keys by default.
    private void OnBrowseKey(object sender, RoutedEventArgs e)
    {
        if (ViewModel is null)
        {
            return;
        }

        string sshFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
        var dialog = new OpenFileDialog
        {
            Title = "Pick your PRIVATE key (not the .pub file)",
            Filter = "Private keys|id_*;*.pem;*.key;*.ppk|All files|*.*",
            InitialDirectory = Directory.Exists(sshFolder) ? sshFolder : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            CheckFileExists = true,
        };

        bool? picked = Window.GetWindow(this) is { } owner ? dialog.ShowDialog(owner) : dialog.ShowDialog();
        if (picked == true)
        {
            ViewModel.EditKeyPath = dialog.FileName;
        }
    }

    private void OnEditorVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        PasswordInput.Clear();
        EnableInput.Clear();
        PassphraseInput.Clear();
    }
}
