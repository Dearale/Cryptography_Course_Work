using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Net.Http;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Cryptography.Contracts;

namespace Cryptography.Client;

public partial class MainWindow : Window
{
    private readonly ApiClient api;
    private readonly ChatHistory history;
    private readonly CancellationTokenSource lifetime = new();
    private Task? logoutRequest;
    private Task closingRooms = Task.CompletedTask;
    private bool registering;
    private bool canClose;

    public MainWindow(ApiClient api, ChatHistory? history = null)
    {
        this.api = api;
        this.history = history ?? new ChatHistory(ChatHistory.DefaultPath);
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
                await api.RegisterAsync(registration, lifetime.Token);
                SetMode(false);
                ShowStatus("Аккаунт создан. Теперь можно войти.", Brushes.DarkGreen);
            }
            else
            {
                UserResponse user = await api.LoginAsync((LoginRequest)request, lifetime.Token);
                if (!lifetime.IsCancellationRequested)
                    await ShowContactsAsync(user);
            }
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception))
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

    private async Task ShowContactsAsync(UserResponse user)
    {
        ContactsView contacts = new(api, user, lifetime.Token, history);
        contacts.LogoutRequested += Logout;
        contacts.SessionExpired += (_, _) => ShowLogin("Сеанс завершён. Войдите снова.");
        Account.Content = contacts;
        AuthForm.Visibility = Visibility.Collapsed;
        Account.Visibility = Visibility.Visible;
        Width = 680;
        await contacts.RefreshAsync();
    }

    private async void Logout(object? sender, EventArgs e)
    {
        if (lifetime.IsCancellationRequested)
            return;

        StopRooms();
        Account.IsEnabled = false;
        bool revoked = true;
        try
        {
            logoutRequest = api.LogoutAsync(CancellationToken.None);
            await closingRooms;
            await history.FlushAsync();
            await logoutRequest;
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception))
        {
            revoked = false;
        }
        finally
        {
            logoutRequest = null;
            Account.IsEnabled = true;
        }

        if (lifetime.IsCancellationRequested)
            return;

        ShowLogin(revoked ? null : "Вход на этом устройстве сброшен. Сервер не подтвердил завершение сеанса.");
    }

    private void ShowLogin(string? message)
    {
        StopRooms();
        Account.Visibility = Visibility.Collapsed;
        Account.Content = null;
        Width = 468;
        AuthForm.Visibility = Visibility.Visible;
        SetMode(false);
        if (message != null)
            ShowStatus(message);
        PasswordInput.Focus();
    }

    private void ShowStatus(string message, Brush? color = null)
    {
        StatusText.Foreground = color ?? Brushes.Firebrick;
        StatusText.Text = message;
        StatusText.Visibility = Visibility.Visible;
    }

    private static string RequestErrorMessage(Exception exception) => exception switch
    {
        HttpRequestException { StatusCode: HttpStatusCode.Conflict } => "Этот логин уже занят.",
        HttpRequestException { StatusCode: HttpStatusCode.Unauthorized } => "Неверный логин или пароль.",
        HttpRequestException { StatusCode: HttpStatusCode.BadRequest } => "Сервер отклонил данные. Проверьте логин и пароль.",
        _ => RequestErrors.Message(exception)
    };

    protected override async void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (e.Cancel || canClose)
            return;

        e.Cancel = true;
        if (lifetime.IsCancellationRequested)
            return;

        lifetime.Cancel();
        StopRooms();
        await Dispatcher.Yield(DispatcherPriority.Normal);
        if (canClose)
            return;

        await closingRooms;
        await history.FlushAsync();
        if (canClose)
            return;

        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(2));
        try
        {
            await (logoutRequest ?? api.LogoutAsync(timeout.Token)).WaitAsync(timeout.Token);
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception))
        {
        }
        finally
        {
            if (!canClose)
            {
                canClose = true;
                Close();
            }
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        canClose = true;
        lifetime.Cancel();
        StopRooms();
        api.Dispose();
        lifetime.Dispose();
        base.OnClosed(e);
    }

    private void StopRooms()
    {
        if (Account.Content is ContactsView contacts)
        {
            Task transfers = contacts.StopRoomKeys();
            closingRooms = closingRooms.IsCompletedSuccessfully ? transfers : Task.WhenAll(closingRooms, transfers);
        }
    }
}
