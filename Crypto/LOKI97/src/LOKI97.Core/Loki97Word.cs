namespace LOKI97.Core;

internal static class Loki97Word
{
    public static ulong Read(byte[] data, int offset)
    {
        ulong value = 0;
        for (int i = 0; i < 8; i++)
            value = (value << 8) | data[offset + i];
        return value;
    }

    public static void Write(ulong value, byte[] data, int offset)
    {
        for (int i = 7; i >= 0; i--)
        {
            data[offset + i] = (byte)value;
            value >>= 8;
        }
    }

    public static byte[] ToBytes(ulong value)
    {
        byte[] result = new byte[8];
        Write(value, result, 0);
        return result;
    }
}
