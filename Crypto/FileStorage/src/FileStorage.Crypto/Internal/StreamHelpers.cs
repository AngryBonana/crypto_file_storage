namespace FileStorage.Crypto.Internal;

internal static class StreamHelpers
{
    public static void ReadExactly(Stream stream, Span<byte> buffer)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = stream.Read(buffer[offset..]);
            if (read == 0)
                throw new ContainerFormatException("Неожиданный конец файла контейнера.");

            offset += read;
        }
    }
}
