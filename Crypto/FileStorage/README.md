# FileStorage

Проекты второй части курсового проекта: серверное хранилище зашифрованных
файлов и клиентское приложение.

## Структура

| Проект | Назначение |
|---|---|
| `FileStorage.Contracts` | DTO запросов/ответов и пути HTTP API, общие для клиента и сервера |
| `FileStorage.Crypto` | Формат контейнера `CFS1` и адаптеры к `Camellia.Core` / `LOKI97.Core` |
| `FileStorage.Server` | REST API на ASP.NET Core |
| `FileStorage.Client` | Консольный клиент (следующий этап) |

## Сервер

```bash
dotnet run --project Crypto/FileStorage/src/FileStorage.Server
```

Сервер слушает `http://localhost:5080`. Данные (SQLite и зашифрованные файлы)
хранятся в каталоге `data/` рядом с проектом сервера. Проверка:

```bash
curl http://localhost:5080/api/health
# {"status":"ok"}
```

Порт и параметры хранилища задаются в `appsettings.json` и
`Properties/launchSettings.json`.

## Контейнер CFS1

Файл, который клиент отправляет на сервер, — самодостаточный контейнер.
Заголовок хранит всё, что нужно для расшифровки, кроме ключа. Сервер видит
только зашифрованные байты и не знает ни алгоритма, ни ключа.

Фиксированная часть заголовка — 60 байт, все многобайтовые числа little-endian.

| Смещение | Размер | Поле |
|---:|---:|---|
| 0 | 4 | магия `CFS1` |
| 4 | 1 | версия формата (1) |
| 5 | 1 | алгоритм: 1 — Camellia, 2 — LOKI97 |
| 6 | 1 | режим: 0 — ECB, 1 — CBC, 2 — PCBC, 3 — CFB, 4 — OFB, 5 — CTR, 6 — RandomDelta |
| 7 | 1 | дополнение: 0 — Zeros, 1 — ANSI X.923, 2 — PKCS#7, 3 — ISO 10126 |
| 8 | 1 | тип ключа: 0 — сырой ключ, 1 — парольная фраза |
| 9 | 1 | резерв (0) |
| 10 | 2 | длина IV в байтах (0 для ECB, 16 для остальных) |
| 12 | 2 | длина соли PBKDF2 (0 или 16) |
| 14 | 2 | длина имени файла в UTF-8 |
| 16 | 4 | число итераций PBKDF2 (0 для сырого ключа) |
| 20 | 8 | длина открытого текста в байтах |
| 28 | 32 | SHA-256 открытого текста |
| 60 | `ivLen` | IV |
| … | `saltLen` | соль PBKDF2 |
| … | `nameLen` | имя файла в UTF-8 |
| … | остаток | шифротекст |

### Ключ

- **Сырой ключ** — 16, 24 или 32 байта (hex или Base64). Длина определяет
  вариант расписания ключей Camellia/LOKI97.
- **Парольная фраза** — ключ выводится через PBKDF2-HMAC-SHA256, 600 000
  итераций по умолчанию, 16-байтовая случайная соль, 32-байтовый ключ.
  Соль и число итераций лежат в заголовке.

Ключ никогда не передаётся на сервер и не сохраняется в контейнере.

### Режим RandomDelta

Параметр `delta` не хранится в заголовке: обе стороны выводят его
детерминированно как `SHA256(key || "FileStorage.RandomDelta")[0..16]`.

### Ограничение Zeros

Дополнение `Zeros` не поддерживает пустой файл и теряет значащие нулевые
байты в конце открытого текста. В клиенте по умолчанию используется `PKCS7`.

## Использование

```csharp
using FileStorage.Crypto;

var key = CryptoKey.FromPassphrase("моя парольная фраза");

var options = new ContainerEncryptOptions
{
    Algorithm = CryptoAlgorithm.Camellia,
    Mode = CryptoMode.Cbc,
    Padding = CryptoPadding.Pkcs7,
    Key = key,
    FileName = "отчёт.pdf"
};

await CryptoContainer.EncryptFileAsync("отчёт.pdf", "отчёт.pdf.cfs", options);

ContainerInfo info = await CryptoContainer.DecryptFileAsync(
    "отчёт.pdf.cfs", "отчёт-восстановленный.pdf", key);
```

Для потоков доступны `CryptoContainer.Encrypt` / `CryptoContainer.Decrypt`.
Выходной поток при шифровании должен поддерживать позиционирование:
заголовок дописывается после шифрования, чтобы не читать файл дважды.

## Ошибки

- `ContainerFormatException` — файл не является контейнером CFS1, неизвестная
  версия/алгоритм/режим, обрезанный заголовок или шифротекст.
- `ContainerIntegrityException` — неверный ключ, несовпадение типа ключа,
  повреждённый шифротекст, несовпадение длины или SHA-256 открытого текста.

## Сборка и тесты

```bash
dotnet build Crypto/Crypto.slnx
dotnet test Crypto/FileStorage/tests/FileStorage.Crypto.Tests
```
