using System.Windows;
using System.Windows.Threading;

namespace WeirdFiles;

public partial class App : Application
{
    public App()
    {
        // English UI: use English number/date formatting regardless of the Windows locale
        var en = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        System.Globalization.CultureInfo.DefaultThreadCurrentCulture = en;
        System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = en;
        System.Threading.Thread.CurrentThread.CurrentCulture = en;
        System.Threading.Thread.CurrentThread.CurrentUICulture = en;
    }

    void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(e.Exception.Message, "Unexpected error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
