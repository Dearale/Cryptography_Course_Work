using System.Net.Http;
using System.Windows;
using Cryptography.Contracts;

namespace Cryptography.Client;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        string address = Environment.GetEnvironmentVariable("CRYPTOGRAPHY_SERVER_URL") ?? "https://localhost:7081";
        if (!Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0)
        {
            MessageBox.Show("Укажите корректный HTTPS-адрес сервера в CRYPTOGRAPHY_SERVER_URL.",
                "Секретный чат", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        FileTransferLimits limits;
        try
        {
            limits = FileTransferLimits.FromEnvironment();
        }
        catch (InvalidOperationException exception)
        {
            MessageBox.Show(exception.Message, "Секретный чат", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        HttpClient http = new(new HttpClientHandler { AllowAutoRedirect = false })
        {
            BaseAddress = new Uri(uri.AbsoluteUri.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(10)
        };
        MainWindow = new MainWindow(new ApiClient(http, limits));
        MainWindow.Show();
    }
}
