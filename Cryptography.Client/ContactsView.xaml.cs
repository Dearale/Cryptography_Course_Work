using System.Collections;
using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Net.Http;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Cryptography.Contracts;
using Cryptography.Core;

namespace Cryptography.Client;

public partial class ContactsView : UserControl
{
    private readonly ApiClient api;
    private readonly ChatHistory history;
    private readonly Guid userId;
    private readonly CancellationToken cancellationToken;
    private ContactsResponse? contacts;
    private UserResponse? foundUser;
    private UserResponse? removalTarget;

    public event EventHandler? LogoutRequested;
    public event EventHandler? SessionExpired;

    public ContactsView(ApiClient api, UserResponse user, CancellationToken cancellationToken, ChatHistory history)
    {
        this.api = api;
        this.history = history;
        userId = user.Id;
        this.cancellationToken = cancellationToken;
        InitializeComponent();
        roomKeyTimer.Tick += PollRoomKeys;
        AccountLogin.Text = user.Login;
        SearchLogin.TextChanged += (_, _) => SetSearchResult(null);
        ModeInput.ItemsSource = Enum.GetValues<CipherMode>();
        ModeInput.SelectedItem = CipherMode.CTR;
        PaddingInput.ItemsSource = Enum.GetValues<PaddingMode>();
        PaddingInput.SelectedItem = PaddingMode.PKCS7;
    }

    public Task RefreshAsync(bool showLoading = true) => RunAsync(async () =>
    {
        await LoadListsAsync();
        if (RoomsTab.IsSelected)
            await LoadRoomsAsync();
        StatusText.Visibility = Visibility.Collapsed;
    }, showLoading);

    private async void Refresh(object sender, RoutedEventArgs e) => await RefreshAsync();

    private void Logout(object sender, RoutedEventArgs e) => LogoutRequested?.Invoke(this, EventArgs.Empty);

    private async void Search(object sender, RoutedEventArgs e) => await SearchAsync();

    private async void SearchKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter)
            return;

        e.Handled = true;
        if (!e.IsRepeat)
            await SearchAsync();
    }

    private async Task SearchAsync()
    {
        ContactTarget target = new() { Login = SearchLogin.Text.Trim() };
        if (!Validator.TryValidateObject(target, new ValidationContext(target), null, validateAllProperties: true))
        {
            ShowStatus("Введите логин от 3 до 32 символов.", Brushes.Firebrick);
            return;
        }

        SetSearchResult(null);
        await RunAsync(async () =>
        {
            UserResponse? user = await api.SearchContactAsync(target.Login, cancellationToken);
            SetSearchResult(user);
            if (user == null)
                ShowStatus("Пользователь с таким логином не найден.", Brushes.Firebrick);
            else
                StatusText.Visibility = Visibility.Collapsed;
        });
    }

    private async void SendRequest(object sender, RoutedEventArgs e)
    {
        if (foundUser is UserResponse user && SendRequestButton.IsVisible)
            await ChangeAsync(() => api.SendContactRequestAsync(new ContactTarget { Login = user.Login }, cancellationToken), "Заявка отправлена.");
    }

    private async void AcceptRequest(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ContactRequestResponse request })
            await ChangeAsync(() => api.AcceptContactAsync(request.Id, cancellationToken), "Заявка принята.");
    }

    private async void RejectRequest(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ContactRequestResponse request })
            await ChangeAsync(() => api.RejectContactAsync(request.Id, cancellationToken), "Заявка отклонена.");
    }

    private void AskRemove(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: UserResponse user })
        {
            removalTarget = user;
            RemoveMessage.Text = $"Удалить контакт {user.Login}? Все комнаты с этим контактом закроются.";
            RemovePrompt.Visibility = Visibility.Visible;
            CancelRemoveButton.Focus();
        }
    }

    private void CancelRemove(object sender, RoutedEventArgs e) => ClearRemoval();

    private async void Remove(object sender, RoutedEventArgs e)
    {
        if (removalTarget is UserResponse user)
        {
            ClearRemoval();
            await ChangeAsync(async () =>
            {
                await api.RemoveContactAsync(user.Id, cancellationToken);
                SetRooms(roomSnapshot.Where(room => room.ContactId != user.Id).ToList());
            }, "Контакт удалён.");
        }
    }

    private void ClearRemoval()
    {
        removalTarget = null;
        RemovePrompt.Visibility = Visibility.Collapsed;
    }

    private async Task LoadListsAsync()
    {
        ContactsResponse lists = await api.GetContactsAsync(cancellationToken);
        contacts = lists;
        SetList(ContactList, EmptyContacts, lists.Contacts);
        SetList(IncomingList, EmptyIncoming, lists.IncomingRequests);
        SetList(OutgoingList, EmptyOutgoing, lists.OutgoingRequests);
        ClearRemoval();
        SetSearchResult(foundUser);
    }

    private static void SetList(ListBox list, TextBlock empty, IList items)
    {
        list.ItemsSource = items;
        list.Visibility = items.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        empty.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SetSearchResult(UserResponse? user)
    {
        foundUser = user;
        SearchResult.Visibility = user == null ? Visibility.Collapsed : Visibility.Visible;
        if (user == null)
            return;

        string state = string.Empty;
        if (contacts?.Contacts.Any(contact => contact.Id == user.Id) == true)
            state = "Уже в контактах";
        else if (contacts?.IncomingRequests.Any(request => request.User.Id == user.Id) == true)
            state = "Есть входящая заявка";
        else if (contacts?.OutgoingRequests.Any(request => request.User.Id == user.Id) == true)
            state = "Заявка уже отправлена";

        FoundLogin.Text = user.Login;
        FoundState.Text = state;
        FoundState.Visibility = state.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        SendRequestButton.Visibility = state.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private Task ChangeAsync(Func<Task> change, string message, Func<Task>? reload = null) => RunAsync(async () =>
    {
        await change();
        try
        {
            await (reload ?? LoadListsAsync)();
            ShowStatus(message, Brushes.DarkGreen);
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception) &&
            exception is not HttpRequestException { StatusCode: HttpStatusCode.Unauthorized })
        {
            if (!cancellationToken.IsCancellationRequested)
                ShowStatus(message + " Не удалось обновить списки.", Brushes.Firebrick);
        }
    });

    private async Task RunAsync(Func<Task> action, bool showLoading = true)
    {
        if (!IsEnabled || cancellationToken.IsCancellationRequested)
            return;

        roomKeyPoll?.Cancel();
        IsEnabled = false;
        if (showLoading)
            ShowStatus("Загрузка…", Brushes.DimGray);
        try
        {
            await action();
        }
        catch (HttpRequestException exception) when (exception.StatusCode == HttpStatusCode.Unauthorized)
        {
            if (!cancellationToken.IsCancellationRequested)
                SessionExpired?.Invoke(this, EventArgs.Empty);
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception))
        {
            if (!cancellationToken.IsCancellationRequested)
                ShowStatus(ActionErrorMessage(exception), Brushes.Firebrick);
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private void ShowStatus(string message, Brush color)
    {
        StatusText.Text = message;
        StatusText.Foreground = color;
        StatusText.Visibility = Visibility.Visible;
    }

    private string ActionErrorMessage(Exception exception) => exception switch
    {
        HttpRequestException { StatusCode: HttpStatusCode.Conflict } => "Контакт или заявка уже существует. Обновите списки.",
        HttpRequestException { StatusCode: HttpStatusCode.NotFound } when RoomsTab.IsSelected =>
            "Комната или контакт больше недоступны. Обновите списки.",
        HttpRequestException { StatusCode: HttpStatusCode.NotFound } => "Контакт или заявка больше недоступны. Обновите списки.",
        _ => RequestErrors.Message(exception)
    };
}
