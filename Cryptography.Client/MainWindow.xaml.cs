using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using Cryptography.Contracts;

namespace Cryptography.Client;

public partial class MainWindow : Window
{
    private readonly AuthClient auth;
    private readonly CancellationTokenSource lifetime = new();
    private bool registering;

    public MainWindow(AuthClient auth)
    {
        this.auth = auth;
        InitializeComponent();
    }

    private void FocusLogin(object sender, RoutedEventArgs e) => LoginInput.Focus();

    private void SwitchMode(object sender, RoutedEventArgs e)
    {
        SetMode(!registering);
        LoginInput.Focus();
    }

    private void SetMode(bool register)
    {
        registering = register;
        FormTitle.Text = register ? "Регистрация" : "Вход";
        Confirmation.Visibility = register ? Visibility.Visible : Visibility.Collapsed;
        SubmitButton.Content = register ? "Зарегистрироваться" : "Войти";
        SwitchButton.Content = register ? "Вернуться ко входу" : "Создать аккаунт";
        PasswordInput.Clear();
        ConfirmInput.Clear();
        StatusText.Text = string.Empty;
        StatusText.Visibility = Visibility.Collapsed;
    }

    private async void Submit(object sender, RoutedEventArgs e)
    {
        string login = LoginInput.Text.Trim();
        string password = PasswordInput.Password;
        if (string.IsNullOrWhiteSpace(login) || string.IsNullOrWhiteSpace(password))
        {
            ShowStatus("Введите логин и пароль.");
            return;
        }

        object request = registering ? new RegisterRequest { Login = login, Password = password }
            : new LoginRequest { Login = login, Password = password };
        List<ValidationResult> errors = [];
        if (!Validator.TryValidateObject(request, new ValidationContext(request), errors, validateAllProperties: true))
        {
            ShowStatus(registering ? errors[0].ErrorMessage ?? "Проверьте логин и пароль."
                : "Логин должен содержать от 3 до 32 символов, пароль — до 128 символов.");
            return;
        }
        if (registering && !string.Equals(password, ConfirmInput.Password, StringComparison.Ordinal))
        {
            ShowStatus("Пароли не совпадают.");
            ConfirmInput.Focus();
            return;
        }

        AuthForm.IsEnabled = false;
        PasswordInput.Clear();
        ConfirmInput.Clear();
        ShowStatus(registering ? "Регистрируем аккаунт…" : "Выполняем вход…", Brushes.DimGray);

        try
        {
            if (request is RegisterRequest registration)
            {
                await auth.RegisterAsync(registration, lifetime.Token);
                SetMode(false);
                ShowStatus("Аккаунт создан. Теперь можно войти.", Brushes.DarkGreen);
            }
            else
            {
                UserResponse user = await auth.LoginAsync((LoginRequest)request, lifetime.Token);
                AccountLogin.Text = user.Login;
                AuthForm.Visibility = Visibility.Collapsed;
                Account.Visibility = Visibility.Visible;
                LogoutButton.Focus();
            }
        }
        catch (Exception exception) when (IsRequestError(exception))
        {
            if (!lifetime.IsCancellationRequested)
                ShowStatus(RequestErrorMessage(exception));
        }
        finally
        {
            AuthForm.IsEnabled = true;
            if (AuthForm.IsVisible)
                PasswordInput.Focus();
        }
    }

    private async void Logout(object sender, RoutedEventArgs e)
    {
        LogoutButton.IsEnabled = false;
        bool revoked = true;
        try
        {
            await auth.LogoutAsync(lifetime.Token);
        }
        catch (Exception exception) when (IsRequestError(exception))
        {
            revoked = false;
        }
        finally
        {
            LogoutButton.IsEnabled = true;
        }

        if (lifetime.IsCancellationRequested)
            return;

        Account.Visibility = Visibility.Collapsed;
        AccountLogin.Text = string.Empty;
        AuthForm.Visibility = Visibility.Visible;
        SetMode(false);
        if (!revoked)
            ShowStatus("Вход на этом устройстве сброшен. Сервер не подтвердил завершение сеанса.");
        PasswordInput.Focus();
    }

    private void ShowStatus(string message, Brush? color = null)
    {
        StatusText.Foreground = color ?? Brushes.Firebrick;
        StatusText.Text = message;
        StatusText.Visibility = Visibility.Visible;
    }

    private static bool IsRequestError(Exception exception) =>
        exception is HttpRequestException or OperationCanceledException or JsonException;

    private static string RequestErrorMessage(Exception exception) => exception switch
    {
        HttpRequestException { StatusCode: HttpStatusCode.Conflict } => "Этот логин уже занят.",
        HttpRequestException { StatusCode: HttpStatusCode.Unauthorized } => "Неверный логин или пароль.",
        HttpRequestException { StatusCode: HttpStatusCode.BadRequest } => "Сервер отклонил данные. Проверьте логин и пароль.",
        HttpRequestException { StatusCode: HttpStatusCode.TooManyRequests } => "Слишком много попыток. Попробуйте позже.",
        HttpRequestException { StatusCode: not null } => "Сервер вернул ошибку. Попробуйте ещё раз.",
        HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => "Не удалось установить HTTPS-соединение. Проверьте сертификат сервера.",
        HttpRequestException => "Не удалось подключиться к серверу.",
        OperationCanceledException => "Сервер не ответил вовремя. Попробуйте ещё раз.",
        _ => "Сервер вернул неожиданный ответ."
    };

    protected override void OnClosed(EventArgs e)
    {
        lifetime.Cancel();
        auth.Dispose();
        lifetime.Dispose();
        base.OnClosed(e);
    }
}
