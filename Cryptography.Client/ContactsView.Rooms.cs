using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Cryptography.Contracts;
using Cryptography.Core;

namespace Cryptography.Client;

public partial class ContactsView
{
    private UserResponse? roomContact;
    private List<RoomResponse> roomSnapshot = [];

    private async void SelectTab(object sender, SelectionChangedEventArgs e)
    {
        if (e.Source != ContactTabs || RoomsTab?.IsSelected != true)
            return;

        StatusText.Visibility = Visibility.Collapsed;
        await Dispatcher.Yield(DispatcherPriority.Loaded);
        if (RoomsTab.IsSelected)
            await RefreshAsync(showLoading: false);
    }

    private void AskCreateRoom(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: UserResponse user })
        {
            roomContact = user;
            RoomFormTitle.Text = $"Новая комната с {user.Login}";
            RoomForm.Visibility = Visibility.Visible;
            RoomsTab.IsSelected = true;
        }
    }

    private void CancelCreateRoom(object sender, RoutedEventArgs e) => ClearRoomForm();

    private async void CreateRoom(object sender, RoutedEventArgs e)
    {
        if (roomContact is not UserResponse user || AlgorithmInput.SelectedValue is not CipherAlgorithm algorithm ||
            ModeInput.SelectedItem is not CipherMode mode || PaddingInput.SelectedItem is not PaddingMode padding)
            return;

        CreateRoomRequest request = new()
        {
            ContactId = user.Id,
            Settings = new RoomCipherSettings { Algorithm = algorithm, Mode = mode, Padding = padding }
        };
        await ChangeAsync(async () =>
        {
            await api.CreateRoomAsync(request, cancellationToken);
            ClearRoomForm();
        }, "Комната создана.", LoadRoomsAsync);
    }

    private void ClearRoomForm()
    {
        roomContact = null;
        RoomForm.Visibility = Visibility.Collapsed;
    }

    private Task LoadRoomsAsync() => LoadRoomsAsync(cancellationToken);

    private async Task LoadRoomsAsync(CancellationToken token)
    {
        List<RoomResponse> rooms = await api.GetRoomsAsync(token);
        token.ThrowIfCancellationRequested();
        SetRooms(rooms);
    }

    private void SetRooms(List<RoomResponse> rooms)
    {
        roomSnapshot = rooms;
        HashSet<Guid> joined = rooms.Where(room => room.IsJoined).Select(room => room.Id).ToHashSet();
        foreach (Guid roomId in roomKeys.Keys.Where(id => !joined.Contains(id)).ToArray())
            ForgetRoomKey(roomId);
        foreach (RoomResponse room in rooms)
            if (!room.IsContactJoined && roomKeys.TryGetValue(room.Id, out RoomExchange? exchange))
                exchange.ClearKey();
        roomKeyTimer.IsEnabled = joined.Count != 0 && !cancellationToken.IsCancellationRequested;
        DisplayRooms();
    }

    private void DisplayRooms()
    {
        Dictionary<Guid, string> logins = contacts?.Contacts.ToDictionary(contact => contact.Id, contact => contact.Login) ?? [];
        List<RoomRow> rows = roomSnapshot.Select(room => new RoomRow(room,
            logins.GetValueOrDefault(room.ContactId, "Неизвестный контакт"), RoomKeyStatus(room),
            roomKeys.GetValueOrDefault(room.Id)?.Chat != null)).ToList();
        if (RoomList.ItemsSource is not List<RoomRow> previous || !previous.SequenceEqual(rows))
            SetList(RoomList, EmptyRooms, rows);
    }

    private async void ToggleRoomConnection(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: RoomRow row })
        {
            RoomResponse room = row.Room;
            if (room.IsJoined)
                await ChangeAsync(() => DisconnectRoomAsync(room, close: false), "Вы вышли из комнаты.", LoadRoomsAsync);
            else
                await ChangeAsync(() => api.JoinRoomAsync(room.Id, cancellationToken), "Вы вошли в комнату.", LoadRoomsAsync);
        }
    }

    private async void CloseRoom(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: RoomRow row } &&
            MessageBox.Show(Window.GetWindow(this), $"Закрыть комнату с {row.Login} для обоих участников?",
                "Закрытие комнаты", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes)
        {
            await ChangeAsync(() => DisconnectRoomAsync(row.Room, close: true), "Комната закрыта.", LoadRoomsAsync);
        }
    }

    private void OpenChat(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: RoomRow row } &&
            roomKeys.GetValueOrDefault(row.Room.Id)?.Chat is RoomChat chat)
            chat.Open(Window.GetWindow(this), row.Login);
    }

    private async Task DisconnectRoomAsync(RoomResponse room, bool close)
    {
        if (close)
        {
            await api.CloseRoomAsync(room.Id, cancellationToken);
            SetRooms(roomSnapshot.Where(item => item.Id != room.Id).ToList());
        }
        else
        {
            await api.LeaveRoomAsync(room.Id, cancellationToken);
            SetRooms(roomSnapshot.Select(item => item.Id == room.Id ? item with { IsJoined = false } : item).ToList());
        }
    }

    private record RoomRow(RoomResponse Room, string Login, string? KeyStatus, bool CanChat)
    {
        public string Summary => $"{Room.Settings.Algorithm.ToString().ToUpperInvariant()} · {Room.Settings.Mode} · {Room.Settings.Padding} · {Room.Id.ToString("N")[..8]}";
        public string ConnectionAction => Room.IsJoined ? "Выйти" : "Войти";
        public string ConnectionState => (Room.IsJoined ? "Вы в комнате" : "Вы вне комнаты") +
            (Room.IsContactJoined ? " · Собеседник в комнате" : " · Собеседник вне комнаты") +
            (KeyStatus == null ? string.Empty : $" · {KeyStatus}");
    }
}
