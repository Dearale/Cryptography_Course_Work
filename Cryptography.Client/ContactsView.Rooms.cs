using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Cryptography.Contracts;
using Cryptography.Core;

namespace Cryptography.Client;

public partial class ContactsView
{
    private UserResponse? roomContact;

    private async void SelectTab(object sender, SelectionChangedEventArgs e)
    {
        if (e.Source != ContactTabs || RoomsTab?.IsSelected != true)
            return;

        await Dispatcher.Yield(DispatcherPriority.Loaded);
        if (RoomsTab.IsSelected)
            await RefreshAsync();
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

    private async Task LoadRoomsAsync()
    {
        List<RoomResponse> rooms = await api.GetRoomsAsync(cancellationToken);
        Dictionary<Guid, string> logins = contacts?.Contacts.ToDictionary(contact => contact.Id, contact => contact.Login) ?? [];
        List<RoomRow> rows = rooms.Select(room => new RoomRow(room, logins.GetValueOrDefault(room.ContactId, "Неизвестный контакт"))).ToList();
        SetList(RoomList, EmptyRooms, rows);
    }

    private async void ToggleRoomConnection(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: RoomRow row })
        {
            RoomResponse room = row.Room;
            await ChangeAsync(() => room.IsJoined ? api.LeaveRoomAsync(room.Id, cancellationToken) : api.JoinRoomAsync(room.Id, cancellationToken),
                room.IsJoined ? "Вы вышли из комнаты." : "Вы вошли в комнату.", LoadRoomsAsync);
        }
    }

    private async void CloseRoom(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: RoomRow row } &&
            MessageBox.Show(Window.GetWindow(this), $"Закрыть комнату с {row.Login} для обоих участников?",
                "Закрытие комнаты", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes)
        {
            await ChangeAsync(() => api.CloseRoomAsync(row.Room.Id, cancellationToken), "Комната закрыта.", LoadRoomsAsync);
        }
    }

    private record RoomRow(RoomResponse Room, string Login)
    {
        public string Summary => $"{Room.Settings.Algorithm.ToString().ToUpperInvariant()} · {Room.Settings.Mode} · {Room.Settings.Padding} · {Room.Id.ToString("N")[..8]}";
        public string ConnectionAction => Room.IsJoined ? "Выйти" : "Войти";
        public string ConnectionState => (Room.IsJoined ? "Вы в комнате" : "Вы вне комнаты") +
            (Room.IsContactJoined ? " · Собеседник в комнате" : " · Собеседник вне комнаты");
    }
}
