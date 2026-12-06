using System.Buffers.Binary;

namespace FileStorage.Crypto.Internal;

internal readonly record struct ContainerHeader(
    CryptoAlgorithm Algorithm,
    CryptoMode Mode,
    CryptoPadding Padding,
    KeyKind KeyKind,
    ushort IvLength,
    ushort SaltLength,
    ushort NameLength,
    uint Iterations,
    long PlaintextLength,
    byte[] PlaintextHash)
{
    public const int FixedSize = 60;
    public const byte CurrentVersion = 1;

    private static ReadOnlySpan<byte> Magic => "CFS1"u8;

    public static ContainerHeader Read(Stream stream)
    {
        byte[] buffer = new byte[FixedSize];
        StreamHelpers.ReadExactly(stream, buffer);

        if (!buffer.AsSpan(0, 4).SequenceEqual(Magic))
            throw new ContainerFormatException("Файл не является контейнером CFS1.");

        byte version = buffer[4];
        if (version != CurrentVersion)
            throw new ContainerFormatException($"Неподдерживаемая версия контейнера: {version}.");

        var header = new ContainerHeader(
            (CryptoAlgorithm)buffer[5],
            (CryptoMode)buffer[6],
            (CryptoPadding)buffer[7],
            (KeyKind)buffer[8],
            BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(10)),
            BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(12)),
            BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(14)),
            BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(16)),
            BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(20)),
            buffer[28..60]);

        header.Validate();
        return header;
    }

    public void Write(Stream stream)
    {
        Span<byte> buffer = stackalloc byte[FixedSize];
        Magic.CopyTo(buffer);
        buffer[4] = CurrentVersion;
        buffer[5] = (byte)Algorithm;
        buffer[6] = (byte)Mode;
        buffer[7] = (byte)Padding;
        buffer[8] = (byte)KeyKind;
        buffer[9] = 0;
        BinaryPrimitives.WriteUInt16LittleEndian(buffer[10..], IvLength);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer[12..], SaltLength);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer[14..], NameLength);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer[16..], Iterations);
        BinaryPrimitives.WriteInt64LittleEndian(buffer[20..], PlaintextLength);
        PlaintextHash.AsSpan().CopyTo(buffer[28..]);
        stream.Write(buffer);
    }

    private void Validate()
    {
        byte algorithm = (byte)Algorithm;
        if (algorithm is < (byte)CryptoAlgorithm.Camellia or > (byte)CryptoAlgorithm.Loki97)
            throw new ContainerFormatException($"Неизвестный алгоритм шифрования: {algorithm}.");

        byte mode = (byte)Mode;
        if (mode > (byte)CryptoMode.RandomDelta)
            throw new ContainerFormatException($"Неизвестный режим шифрования: {mode}.");

        byte padding = (byte)Padding;
        if (padding > (byte)CryptoPadding.Iso10126)
            throw new ContainerFormatException($"Неизвестный режим дополнения: {padding}.");

        byte keyKind = (byte)KeyKind;
        if (keyKind > (byte)FileStorage.Crypto.KeyKind.Passphrase)
            throw new ContainerFormatException($"Неизвестный тип ключа: {keyKind}.");

        if (Mode == CryptoMode.Ecb)
        {
            if (IvLength != 0)
                throw new ContainerFormatException("В режиме ECB не должно быть вектора инициализации.");
        }
        else if (IvLength != CryptoContainer.BlockSize)
        {
            throw new ContainerFormatException($"Некорректная длина IV: {IvLength}.");
        }

        if (KeyKind == FileStorage.Crypto.KeyKind.Raw)
        {
            if (SaltLength != 0 || Iterations != 0)
                throw new ContainerFormatException("Для сырого ключа не должно быть соли и итераций PBKDF2.");
        }
        else
        {
            if (SaltLength != CryptoKey.SaltSize)
                throw new ContainerFormatException($"Некорректная длина соли: {SaltLength}.");
            if (Iterations == 0)
                throw new ContainerFormatException("Для парольной фразы не задано число итераций PBKDF2.");
            if (Iterations > 10_000_000)
                throw new ContainerFormatException("Недопустимо большое число итераций PBKDF2.");
        }

        if (PlaintextLength < 0)
            throw new ContainerFormatException("Некорректная длина открытого текста.");
    }
}
