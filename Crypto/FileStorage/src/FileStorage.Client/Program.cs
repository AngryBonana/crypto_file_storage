using System.Text;
using System.Text.Json;
using FileStorage.Client;
using FileStorage.Contracts;

string server = Environment.GetEnvironmentVariable("FILE_STORAGE_SERVER") ?? "http://localhost:5080";

if (args.Length == 0 || args[0] is "help" or "-h" or "--help")
{
    PrintHelp();
    return 0;
}

try
{
    using var api = new ApiClient(server);

    switch (args[0])
    {
        case "register":
            return await RegisterAsync(api, args[1..]);
        case "login":
            return await LoginAsync(api, args[1..]);
        case "logout":
            return await LogoutAsync(api, args[1..]);
        case "start":
            return await StartAsync(api, args[1..]);
        default:
            Console.Error.WriteLine($"Неизвестная команда: {args[0]}");
            PrintHelp();
            return 1;
    }
}
catch (HttpRequestException ex)
{
    Console.Error.WriteLine($"Не удалось подключиться к серверу: {ex.Message}");
    return 1;
}
catch (ApiException ex)
{
    Console.Error.WriteLine($"Ошибка сервера ({ex.StatusCode}): {ex.Message}");
    return 1;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Ошибка: {ex.Message}");
    return 1;
}

static async Task<int> RegisterAsync(ApiClient api, string[] args)
{
    if (args.Length != 1)
    {
        Console.Error.WriteLine("Использование: register <логин>");
        return 1;
    }

    string username = args[0].Trim();
    string password = ConsoleHelpers.ReadPassword("Пароль: ");
    string confirm = ConsoleHelpers.ReadPassword("Повторите пароль: ");

    if (password != confirm)
    {
        Console.Error.WriteLine("Пароли не совпадают.");
        return 1;
    }

    UserResponse user = await api.RegisterAsync(username, password);
    Console.WriteLine($"Пользователь {user.Username} создан.");
    Console.WriteLine($"Теперь выполните вход: login {user.Username}");

    return 0;
}

static async Task<int> LoginAsync(ApiClient api, string[] args)
{
    if (args.Length != 1)
    {
        Console.Error.WriteLine("Использование: login <логин>");
        return 1;
    }

    string username = args[0].Trim();
    string password = ConsoleHelpers.ReadPassword("Пароль: ");

    AuthResponse auth = await api.LoginAsync(username, password);
    SessionStore.Save(new Session(auth.Token, username, auth.ExpiresAt));

    Console.WriteLine($"Вход выполнен. Токен действует до {auth.ExpiresAt.ToLocalTime():dd.MM.yyyy HH:mm}.");

    return 0;
}

static async Task<int> LogoutAsync(ApiClient api, string[] args)
{
    if (args.Length != 0)
    {
        Console.Error.WriteLine("Использование: logout");
        return 1;
    }

    Session? session = SessionStore.Load();

    if (session is null)
    {
        Console.WriteLine("Вы не вошли в систему.");
        return 0;
    }

    try
    {
        await api.LogoutAsync(session.Token);
    }
    catch (ApiException ex) when (ex.StatusCode == 401)
    {
    }

    SessionStore.Delete();
    Console.WriteLine("Вы вышли из системы.");

    return 0;
}

static async Task<int> StartAsync(ApiClient api, string[] args)
{
    if (args.Length != 0)
    {
        Console.Error.WriteLine("Использование: start");
        return 1;
    }

    Session? session = SessionStore.Load();

    if (session is null)
    {
        Console.Error.WriteLine("Сначала выполните login <логин>.");
        return 1;
    }

    if (session.ExpiresAt <= DateTimeOffset.UtcNow)
    {
        SessionStore.Delete();
        Console.Error.WriteLine("Сессия истекла. Выполните login <логин>.");
        return 1;
    }

    return await new Menu(api, session).RunAsync();
}

static void PrintHelp()
{
    Console.WriteLine(
        """
        FileStorage — клиент хранилища зашифрованных файлов

        Использование:
          client register <логин>
          client login <логин>
          client start
          client logout
          client help

        Интерактивный режим:
          1 — показать файлы
          2 — загрузить файл
          3 — скачать файл
          4 — удалить файл
          0 — закрыть приложение

        При загрузке каждый раз выбираются алгоритм, режим и дополнение,
        затем вводится парольная фраза. Дополнение Zeros не рекомендуется:
        оно не поддерживает пустые файлы и теряет нулевые байты в конце.

        Адрес сервера задаётся переменной FILE_STORAGE_SERVER
        (по умолчанию http://localhost:5080).
        """);
}

namespace FileStorage.Client
{
    public sealed record Session(string Token, string Username, DateTimeOffset ExpiresAt);

    public static class SessionStore
    {
        private static string DirectoryPath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".file-storage");

        private static string FilePath => Path.Combine(DirectoryPath, "session.json");

        public static Session? Load()
        {
            if (!File.Exists(FilePath))
                return null;

            try
            {
                string json = File.ReadAllText(FilePath);
                return JsonSerializer.Deserialize<Session>(json);
            }
            catch (JsonException)
            {
                return null;
            }
            catch (IOException)
            {
                return null;
            }
        }

        public static void Save(Session session)
        {
            Directory.CreateDirectory(DirectoryPath);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(session));
        }

        public static void Delete()
        {
            if (File.Exists(FilePath))
                File.Delete(FilePath);
        }
    }

    public static class ConsoleHelpers
    {
        public static string ReadPassword(string prompt)
        {
            Console.Write(prompt);

            if (Console.IsInputRedirected)
            {
                string line = Console.ReadLine() ?? string.Empty;
                Console.WriteLine();
                return line;
            }

            var password = new StringBuilder();
            ConsoleKeyInfo key;

            while ((key = Console.ReadKey(intercept: true)).Key != ConsoleKey.Enter)
            {
                if (key.Key == ConsoleKey.Backspace)
                {
                    if (password.Length > 0)
                        password.Length--;
                }
                else if (!char.IsControl(key.KeyChar))
                {
                    password.Append(key.KeyChar);
                }
            }

            Console.WriteLine();
            return password.ToString();
        }

        public static string FormatSize(long bytes)
        {
            string[] units = { "Б", "КБ", "МБ", "ГБ" };
            double value = bytes;
            int unit = 0;

            while (value >= 1024 && unit < units.Length - 1)
            {
                value /= 1024;
                unit++;
            }

            return unit == 0
                ? $"{bytes} {units[unit]}"
                : $"{value:0.##} {units[unit]}";
        }
    }
}
