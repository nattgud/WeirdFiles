using System.Windows;
using System.Windows.Threading;

namespace WeirdFiles;

public partial class App : Application
{
    void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(e.Exception.Message, "Oväntat fel", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
