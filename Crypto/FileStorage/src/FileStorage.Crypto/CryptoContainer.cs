using System.Security.Cryptography;
using System.Text;
using FileStorage.Crypto.Internal;

namespace FileStorage.Crypto;

public static class CryptoContainer
{
    public const int BlockSize = 16;
    public const int HeaderSize = ContainerHeader.FixedSize;

    private const int StreamBufferSize = 81920;
    private const int MaxPbkdf2Iterations = 10_000_000;

    public static void Encrypt(
        Stream plaintext,
        Stream container,
        ContainerEncryptOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Key);

        if (!plaintext.CanRead)
            throw new ArgumentException("Поток открытого текста должен поддерживать чтение.", nameof(plaintext));

        if (!container.CanWrite || !container.CanSeek)
            throw new ArgumentException("Поток контейнера должен поддерживать запись и позиционирование.", nameof(container));

        CryptoKey key = options.Key;
        byte[] fileNameBytes = Encoding.UTF8.GetBytes(options.FileName ?? string.Empty);

        if (fileNameBytes.Length > ushort.MaxValue)
            throw new ArgumentException("Имя файла слишком длинное.", nameof(options));

        if (key.Kind == KeyKind.Passphrase &&
            options.Pbkdf2Iterations is <= 0 or > MaxPbkdf2Iterations)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                $"Число итераций PBKDF2 должно быть в диапазоне 1..{MaxPbkdf2Iterations}.");
        }

        byte[] iv = options.Mode == CryptoMode.Ecb
            ? Array.Empty<byte>()
            : RandomNumberGenerator.GetBytes(BlockSize);

        byte[]? salt = key.Kind == KeyKind.Passphrase
            ? RandomNumberGenerator.GetBytes(CryptoKey.SaltSize)
            : null;

        byte[] derivedKey = key.DeriveKey(salt, options.Pbkdf2Iterations);

        try
        {
            byte[]? delta = options.Mode == CryptoMode.RandomDelta
                ? DeriveRandomDelta(derivedKey)
                : null;

            long headerStart = container.Position;
            container.Write(new byte[HeaderSize]);
            container.Write(iv);

            if (salt is not null)
                container.Write(salt);

            container.Write(fileNameBytes);

            using var hashingInput = new HashingReadStream(plaintext);

            using (ICryptoContext context = CryptoContextFactory.Create(
                       options.Algorithm,
                       derivedKey,
                       options.Mode,
                       options.Padding,
                       iv.Length == 0 ? null : iv,
                       delta))
            {
                context.Encrypt(hashingInput, container, cancellationToken);
            }

            if (hashingInput.BytesRead == 0 && options.Padding == CryptoPadding.Zeros)
                throw new ArgumentException("Режим дополнения Zeros не поддерживает пустой файл.", nameof(plaintext));

            long containerEnd = container.Position;
            byte[] plaintextHash = hashingInput.GetHash();

            var header = new ContainerHeader(
                options.Algorithm,
                options.Mode,
                options.Padding,
                key.Kind,
                (ushort)iv.Length,
                (ushort)(salt?.Length ?? 0),
                (ushort)fileNameBytes.Length,
                key.Kind == KeyKind.Passphrase ? (uint)options.Pbkdf2Iterations : 0u,
                hashingInput.BytesRead,
                plaintextHash);

            container.Position = headerStart;
            header.Write(container);
            container.Position = containerEnd;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derivedKey);
        }
    }

    public static ContainerInfo Decrypt(
        Stream container,
        Stream plaintext,
        CryptoKey key,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(key);

        if (!container.CanRead)
            throw new ArgumentException("Поток контейнера должен поддерживать чтение.", nameof(container));

        if (!plaintext.CanWrite)
            throw new ArgumentException("Поток открытого текста должен поддерживать запись.", nameof(plaintext));

        ContainerHeader header = ContainerHeader.Read(container);

        if (key.Kind != header.KeyKind)
            throw new ContainerIntegrityException("Тип ключа не соответствует контейнеру.");

        byte[] iv = ReadBlock(container, header.IvLength);
        byte[] salt = ReadBlock(container, header.SaltLength);
        byte[] nameBytes = ReadBlock(container, header.NameLength);

        if (container.CanSeek)
        {
            long ciphertextLength = container.Length - container.Position;
            if (ciphertextLength <= 0)
                throw new ContainerFormatException("Контейнер не содержит шифротекста.");
            if (ciphertextLength % BlockSize != 0)
                throw new ContainerFormatException("Длина шифротекста не кратна размеру блока.");
        }

        byte[] derivedKey = key.DeriveKey(salt, (int)header.Iterations);
        byte[]? delta = header.Mode == CryptoMode.RandomDelta
            ? DeriveRandomDelta(derivedKey)
            : null;

        long outputStart = plaintext.CanSeek ? plaintext.Position : 0;

        try
        {
            using var hashingOutput = new HashingWriteStream(plaintext);

            try
            {
                using ICryptoContext context = CryptoContextFactory.Create(
                    header.Algorithm,
                    derivedKey,
                    header.Mode,
                    header.Padding,
                    iv.Length == 0 ? null : iv,
                    delta);

                context.Decrypt(container, hashingOutput, cancellationToken);
            }
            catch (Exception ex) when (IsCryptoFailure(ex))
            {
                throw new ContainerIntegrityException("Неверный ключ или повреждённый контейнер.", ex);
            }

            byte[] actualHash = hashingOutput.GetHash();

            if (hashingOutput.BytesWritten != header.PlaintextLength ||
                !CryptographicOperations.FixedTimeEquals(actualHash, header.PlaintextHash))
            {
                throw new ContainerIntegrityException("Неверный ключ или повреждённый контейнер.");
            }

            return new ContainerInfo(
                header.Algorithm,
                header.Mode,
                header.Padding,
                Encoding.UTF8.GetString(nameBytes),
                header.PlaintextLength,
                header.PlaintextHash);
        }
        catch
        {
            RestoreOutput(plaintext, outputStart);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derivedKey);
        }
    }

    public static Task EncryptFileAsync(
        string sourcePath,
        string destinationPath,
        ContainerEncryptOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        return Task.Run(() =>
        {
            string tempPath = CreateTempPath(destinationPath);

            try
            {
                using (var input = new FileStream(
                           sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read,
                           StreamBufferSize, FileOptions.SequentialScan))
                using (var output = new FileStream(
                           tempPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
                           StreamBufferSize, FileOptions.SequentialScan))
                {
                    Encrypt(input, output, options, cancellationToken);
                }

                File.Move(tempPath, destinationPath, overwrite: true);
            }
            catch
            {
                TryDelete(tempPath);
                throw;
            }
        }, cancellationToken);
    }

    public static Task<ContainerInfo> DecryptFileAsync(
        string containerPath,
        string destinationPath,
        CryptoKey key,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(containerPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        ArgumentNullException.ThrowIfNull(key);

        return Task.Run(() =>
        {
            string tempPath = CreateTempPath(destinationPath);

            try
            {
                ContainerInfo info;

                using (var input = new FileStream(
                           containerPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                           StreamBufferSize, FileOptions.SequentialScan))
                using (var output = new FileStream(
                           tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                           StreamBufferSize, FileOptions.SequentialScan))
                {
                    info = Decrypt(input, output, key, cancellationToken);
                }

                File.Move(tempPath, destinationPath, overwrite: true);
                return info;
            }
            catch
            {
                TryDelete(tempPath);
                throw;
            }
        }, cancellationToken);
    }

    private static byte[] ReadBlock(Stream stream, int length)
    {
        if (length == 0)
            return Array.Empty<byte>();

        byte[] buffer = new byte[length];
        StreamHelpers.ReadExactly(stream, buffer);
        return buffer;
    }

    private static byte[] DeriveRandomDelta(byte[] key)
    {
        ReadOnlySpan<byte> suffix = "FileStorage.RandomDelta"u8;
        byte[] buffer = new byte[key.Length + suffix.Length];

        try
        {
            key.CopyTo(buffer, 0);
            suffix.CopyTo(buffer.AsSpan(key.Length));
            byte[] hash = SHA256.HashData(buffer);
            return hash[..BlockSize];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static bool IsCryptoFailure(Exception exception) =>
        exception is ArgumentException or CryptographicException or EndOfStreamException ||
        exception.GetType() == typeof(Exception);

    private static void RestoreOutput(Stream output, long start)
    {
        if (!output.CanSeek)
            return;

        output.SetLength(start);
        output.Position = start;
    }

    private static string CreateTempPath(string destinationPath) =>
        destinationPath + ".tmp-" + Guid.NewGuid().ToString("N");

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Временный файл мог не создаться или уже быть удалённым.
        }
    }
}
