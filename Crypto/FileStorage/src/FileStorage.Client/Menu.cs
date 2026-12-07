using FileStorage.Contracts;
using FileStorage.Crypto;

namespace FileStorage.Client;

public sealed class Menu
{
    private readonly ApiClient _api;
    private readonly Session _session;

    public Menu(ApiClient api, Session session)
    {
        _api = api;
        _session = session;
    }

    public async Task<int> RunAsync()
    {
        Console.WriteLine();
        Console.WriteLine($"Вы вошли как {_session.Username}.");
        Console.WriteLine($"Токен действует до {_session.ExpiresAt.ToLocalTime():dd.MM.yyyy HH:mm}.");

        while (true)
        {
            Console.WriteLine();
            Console.WriteLine("1. Показать файлы");
            Console.WriteLine("2. Загрузить файл");
            Console.WriteLine("3. Скачать файл");
            Console.WriteLine("4. Удалить файл");
            Console.WriteLine("0. Закрыть приложение");

            int choice = ReadNumber("Выберите пункт: ", 0, 4);

            try
            {
                switch (choice)
                {
                    case 0:
                        Console.WriteLine("Токен сохранён. Для выхода из аккаунта выполните logout.");
                        return 0;
                    case 1:
                        await ShowFilesAsync();
                        break;
                    case 2:
                        await UploadAsync();
                        break;
                    case 3:
                        await DownloadAsync();
                        break;
                    case 4:
                        await DeleteAsync();
                        break;
                }
            }
            catch (ApiException ex) when (ex.StatusCode == 401)
            {
                Console.Error.WriteLine("Сессия недействительна. Выполните login <логин>.");
                return 1;
            }
            catch (ApiException ex)
            {
                Console.Error.WriteLine($"Ошибка сервера ({ex.StatusCode}): {ex.Message}");
            }
            catch (ContainerException ex)
            {
                Console.Error.WriteLine($"Ошибка контейнера: {ex.Message}");
            }
            catch (HttpRequestException ex)
            {
                Console.Error.WriteLine($"Не удалось подключиться к серверу: {ex.Message}");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка: {ex.Message}");
            }
        }
    }

    private async Task ShowFilesAsync()
    {
        List<StoredFileResponse> files = await _api.GetFilesAsync(_session.Token);
        PrintFiles(files);
    }

    private async Task UploadAsync()
    {
        string? input = ReadInput("Путь к файлу (0 — отмена): ");

        if (string.IsNullOrWhiteSpace(input) || input == "0")
            return;

        string path = input.Trim('"', '\'');

        if (!File.Exists(path))
        {
            Console.Error.WriteLine($"Файл не найден: {path}");
            return;
        }

        CryptoAlgorithm algorithm = Choose("Алгоритм", new[]
        {
            ("Camellia", CryptoAlgorithm.Camellia),
            ("LOKI97", CryptoAlgorithm.Loki97)
        });

        CryptoMode mode = Choose("Режим", new[]
        {
            ("ECB", CryptoMode.Ecb),
            ("CBC", CryptoMode.Cbc),
            ("PCBC", CryptoMode.Pcbc),
            ("CFB", CryptoMode.Cfb),
            ("OFB", CryptoMode.Ofb),
            ("CTR", CryptoMode.Ctr),
            ("RandomDelta", CryptoMode.RandomDelta)
        }, defaultIndex: 1);

        CryptoPadding padding = Choose("Дополнение", new[]
        {
            ("PKCS7", CryptoPadding.Pkcs7),
            ("ANSI X.923", CryptoPadding.AnsiX923),
            ("ISO 10126", CryptoPadding.Iso10126),
            ("Zeros (не рекомендуется)", CryptoPadding.Zeros)
        }, note: "Zeros не поддерживает пустые файлы и теряет нулевые байты в конце.");

        if (padding == CryptoPadding.Zeros && new FileInfo(path).Length == 0)
        {
            Console.Error.WriteLine("Дополнение Zeros не поддерживает пустые файлы.");
            return;
        }

        string passphrase = ReadPassphrase();

        string containerPath = Path.Combine(
            Path.GetTempPath(), $"file-storage-{Guid.NewGuid():N}.cfs");

        try
        {
            Console.WriteLine("Шифрование...");

            var options = new ContainerEncryptOptions
            {
                Algorithm = algorithm,
                Mode = mode,
                Padding = padding,
                Key = CryptoKey.FromPassphrase(passphrase),
                FileName = Path.GetFileName(path)
            };

            await CryptoContainer.EncryptFileAsync(path, containerPath, options);

            Console.WriteLine("Загрузка...");

            StoredFileResponse file = await _api.UploadAsync(
                containerPath, Path.GetFileName(path) + ".cfs", _session.Token);

            Console.WriteLine($"Файл загружен: {file.Name}");
            Console.WriteLine($"Размер: {ConsoleHelpers.FormatSize(file.SizeBytes)}");
        }
        finally
        {
            File.Delete(containerPath);
        }
    }

    private async Task DownloadAsync()
    {
        StoredFileResponse? file = await SelectFileAsync("Номер файла");

        if (file is null)
            return;

        string? input = ReadInput("Каталог для сохранения [текущий]: ");

        string directory = string.IsNullOrWhiteSpace(input)
            ? Directory.GetCurrentDirectory()
            : Path.GetFullPath(input.Trim('"', '\''));

        Directory.CreateDirectory(directory);

        string passphrase = ReadPassphrase();

        string containerPath = Path.Combine(
            Path.GetTempPath(), $"file-storage-{Guid.NewGuid():N}.cfs");

        string outputPath = Path.Combine(
            Path.GetTempPath(), $"file-storage-{Guid.NewGuid():N}.out");

        try
        {
            Console.WriteLine("Скачивание...");
            await _api.DownloadAsync(file.Id, containerPath, _session.Token);

            Console.WriteLine("Расшифровка...");
            ContainerInfo info = await CryptoContainer.DecryptFileAsync(
                containerPath, outputPath, CryptoKey.FromPassphrase(passphrase));

            string fileName = Path.GetFileName(info.FileName);

            if (string.IsNullOrWhiteSpace(fileName))
                fileName = file.Id.ToString("N");

            string destinationPath = Path.Combine(directory, fileName);
            File.Copy(outputPath, destinationPath, overwrite: true);

            Console.WriteLine($"Файл сохранён: {destinationPath}");
            Console.WriteLine($"Размер: {ConsoleHelpers.FormatSize(info.PlaintextLength)}");
        }
        finally
        {
            File.Delete(containerPath);
            File.Delete(outputPath);
        }
    }

    private async Task DeleteAsync()
    {
        StoredFileResponse? file = await SelectFileAsync("Номер файла");

        if (file is null)
            return;

        Console.Write($"Удалить «{file.Name}»? (y/n): ");
        string? answer = Console.ReadLine()?.Trim().ToLowerInvariant();

        if (answer is not ("y" or "yes" or "д" or "да"))
        {
            Console.WriteLine("Удаление отменено.");
            return;
        }

        await _api.DeleteAsync(file.Id, _session.Token);
        Console.WriteLine("Файл удалён.");
    }

    private async Task<StoredFileResponse?> SelectFileAsync(string prompt)
    {
        List<StoredFileResponse> files = await _api.GetFilesAsync(_session.Token);

        if (files.Count == 0)
        {
            Console.WriteLine("Файлов нет.");
            return null;
        }

        PrintFiles(files);

        int number = ReadNumber($"{prompt} (0 — отмена): ", 0, files.Count);
        return number == 0 ? null : files[number - 1];
    }

    private static void PrintFiles(List<StoredFileResponse> files)
    {
        if (files.Count == 0)
        {
            Console.WriteLine("Файлов нет.");
            return;
        }

        Console.WriteLine();
        Console.WriteLine($"{"№",3}  {"Имя",-30}  {"Размер",10}  Загружен");
        Console.WriteLine(new string('-', 78));

        for (int i = 0; i < files.Count; i++)
        {
            StoredFileResponse file = files[i];
            Console.WriteLine(
                $"{i + 1,3}  {Truncate(file.Name, 30),-30}  " +
                $"{ConsoleHelpers.FormatSize(file.SizeBytes),10}  " +
                $"{file.CreatedAt.ToLocalTime():dd.MM.yyyy HH:mm}");
            Console.WriteLine($"     Путь: {file.Path}");
        }
    }

    private static T Choose<T>(
        string title,
        (string Name, T Value)[] items,
        int defaultIndex = 0,
        string? note = null)
    {
        Console.WriteLine();
        Console.WriteLine(title + ":");

        for (int i = 0; i < items.Length; i++)
            Console.WriteLine($"  {i + 1}. {items[i].Name}");

        if (note is not null)
            Console.WriteLine("     " + note);

        int choice = ReadNumber($"Выбор [{defaultIndex + 1}]: ", 1, items.Length, defaultIndex + 1);
        return items[choice - 1].Value;
    }

    private static string ReadPassphrase()
    {
        string passphrase = ConsoleHelpers.ReadPassword("Парольная фраза: ");

        if (string.IsNullOrWhiteSpace(passphrase))
            throw new ArgumentException("Парольная фраза не может быть пустой.");

        return passphrase;
    }

    private static int ReadNumber(string prompt, int min, int max, int? defaultValue = null)
    {
        while (true)
        {
            string? input = ReadInput(prompt);

            if (input is null)
                return defaultValue ?? min;

            if (input.Length == 0)
            {
                if (defaultValue is not null)
                    return defaultValue.Value;
            }
            else if (int.TryParse(input, out int value) && value >= min && value <= max)
            {
                return value;
            }

            Console.WriteLine($"Введите число от {min} до {max}.");
        }
    }

    private static string? ReadInput(string prompt)
    {
        Console.Write(prompt);
        return Console.ReadLine()?.Trim();
    }

    private static string Truncate(string value, int length) =>
        value.Length <= length ? value : value[..(length - 1)] + "…";
}
