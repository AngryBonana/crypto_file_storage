using Camellia.Core.BitPermutation;

namespace Camellia.Core;

internal static class CamelliaBlock
{
    public static byte[] Xor(byte[] left, byte[] right)
    {
        if (left.Length != right.Length)
            throw new ArgumentException("Длины операндов XOR должны совпадать.");

        byte[] result = new byte[left.Length];
        for (int i = 0; i < left.Length; i++)
            result[i] = (byte)(left[i] ^ right[i]);
        return result;
    }

    public static byte[] Combine(byte[] left, byte[] right)
    {
        byte[] result = new byte[left.Length + right.Length];
        Array.Copy(left, 0, result, 0, left.Length);
        Array.Copy(right, 0, result, left.Length, right.Length);
        return result;
    }

    public static (byte[] Left, byte[] Right) Split(byte[] value)
    {
        if (value.Length % 2 != 0)
            throw new ArgumentException("Длина блока должна быть чётной.", nameof(value));

        int half = value.Length / 2;
        return (value[..half], value[half..]);
    }

    public static byte[] RotateLeft(byte[] value, int bits)
    {
        int bitCount = value.Length * 8;
        int shift = bits % bitCount;

        int[] rule = new int[bitCount];
        for (int i = 0; i < bitCount; i++)
            rule[i] = (i + shift) % bitCount + 1;

        return BitPermuter.Permute(value, rule, BitOrder.MsbFirst, 1);
    }
}
