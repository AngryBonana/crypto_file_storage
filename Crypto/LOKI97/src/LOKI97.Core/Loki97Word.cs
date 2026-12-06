namespace LOKI97.Core;

internal static class Loki97Word
{
    public const int Size = 8;

    public static byte[] Add(byte[] left, byte[] right)
    {
        byte[] result = new byte[Size];
        int carry = 0;

        for (int i = Size - 1; i >= 0; i--)
        {
            int sum = left[i] + right[i] + carry;
            result[i] = (byte)sum;
            carry = sum >> 8;
        }

        return result;
    }

    public static byte[] Subtract(byte[] left, byte[] right)
    {
        byte[] result = new byte[Size];
        int borrow = 0;

        for (int i = Size - 1; i >= 0; i--)
        {
            int difference = left[i] - right[i] - borrow;

            if (difference < 0)
            {
                difference += 256;
                borrow = 1;
            }
            else
            {
                borrow = 0;
            }

            result[i] = (byte)difference;
        }

        return result;
    }

    public static byte[] Xor(byte[] left, byte[] right)
    {
        byte[] result = new byte[Size];

        for (int i = 0; i < Size; i++)
            result[i] = (byte)(left[i] ^ right[i]);

        return result;
    }

    public static int GetBits(byte[] data, int bitOffset, int bitCount)
    {
        int value = 0;

        for (int i = 0; i < bitCount; i++)
        {
            int position = bitOffset + i;
            int bit = (data[position / 8] >> (7 - position % 8)) & 1;
            value = (value << 1) | bit;
        }

        return value;
    }
}
