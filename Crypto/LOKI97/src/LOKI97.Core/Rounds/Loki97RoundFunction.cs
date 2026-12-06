using LOKI97.Core.Abstractions;

namespace LOKI97.Core.Rounds;

public sealed class Loki97RoundFunction : IRoundFunction
{
    private const int S1Size = 1 << 13;
    private const int S2Size = 1 << 11;
    private const int S1Polynomial = 0x2911;
    private const int S2Polynomial = 0xAA7;

    private static readonly byte[] S1 = CreateSBox(S1Size, S1Polynomial);
    private static readonly byte[] S2 = CreateSBox(S2Size, S2Polynomial);

    public byte[] Transform(byte[] block, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(roundKey);

        if (block.Length != 8)
            throw new ArgumentException("Длина блока должна быть 8 байт.", nameof(block));
        if (roundKey.Length != 8)
            throw new ArgumentException("Длина ключа должна быть 8 байт.", nameof(roundKey));

        ulong a = Loki97Word.Read(block, 0);
        ulong b = Loki97Word.Read(roundKey, 0);
        return Loki97Word.ToBytes(F(a, b));
    }

    public static ulong F(ulong a, ulong b)
    {
        // f(A, B) = Sb(P(Sa(E(KP(A, B)))), B).
        uint al = (uint)(a >> 32);
        uint ar = (uint)a;
        uint br = (uint)b;

        uint dl = (al & ~br) | (ar & br);
        uint dr = (ar & ~br) | (al & br);
        ulong d = ((ulong)dl << 32) | dr;

        ulong e =
            ((ulong)S1[(int)(((d & 0x1F) << 8) | ((d >> 56) & 0xFF))] << 56) |
            ((ulong)S2[(int)((d >> 48) & 0x7FF)] << 48) |
            ((ulong)S1[(int)((d >> 40) & 0x1FFF)] << 40) |
            ((ulong)S2[(int)((d >> 32) & 0x7FF)] << 32) |
            ((ulong)S2[(int)((d >> 24) & 0x7FF)] << 24) |
            ((ulong)S1[(int)((d >> 16) & 0x1FFF)] << 16) |
            ((ulong)S2[(int)((d >> 8) & 0x7FF)] << 8) |
            S1[(int)(d & 0x1FFF)];

        e = Permute(e);
        return SubstituteWithKey(e, b);
    }

    private static ulong Permute(ulong value)
    {
        ulong result = 0;

        // P переводит входной бит i в позицию (i % 8) * 8 + 7 - i / 8.
        for (int bit = 0; bit < 64; bit++)
        {
            if (((value >> bit) & 1) == 0)
                continue;

            int outputBit = (bit % 8) * 8 + 7 - bit / 8;
            result |= 1UL << outputBit;
        }

        return result;
    }

    private static ulong SubstituteWithKey(ulong e, ulong b)
    {
        uint key = (uint)(b >> 32);

        return
            ((ulong)S2[(int)(((e >> 56) & 0xFF) | (((key >> 29) & 0x07) << 8))] << 56) |
            ((ulong)S2[(int)(((e >> 48) & 0xFF) | (((key >> 26) & 0x07) << 8))] << 48) |
            ((ulong)S1[(int)(((e >> 40) & 0xFF) | (((key >> 21) & 0x1F) << 8))] << 40) |
            ((ulong)S1[(int)(((e >> 32) & 0xFF) | (((key >> 16) & 0x1F) << 8))] << 32) |
            ((ulong)S2[(int)(((e >> 24) & 0xFF) | (((key >> 13) & 0x07) << 8))] << 24) |
            ((ulong)S2[(int)(((e >> 16) & 0xFF) | (((key >> 10) & 0x07) << 8))] << 16) |
            ((ulong)S1[(int)(((e >> 8) & 0xFF) | (((key >> 5) & 0x1F) << 8))] << 8) |
            S1[(int)((e & 0xFF) | ((key & 0x1F) << 8))];
    }

    private static byte[] CreateSBox(int size, int polynomial)
    {
        byte[] table = new byte[size];
        int mask = size - 1;

        for (int i = 0; i < size; i++)
            table[i] = (byte)(Cube(i ^ mask, size, polynomial) & 0xFF);

        return table;
    }

    private static int Cube(int value, int size, int polynomial)
    {
        int square = Multiply(value, value, size, polynomial);
        return Multiply(square, value, size, polynomial);
    }

    private static int Multiply(int a, int b, int size, int polynomial)
    {
        int result = 0;

        while (b != 0)
        {
            if ((b & 1) != 0)
                result ^= a;

            a <<= 1;
            if (a >= size)
                a ^= polynomial;

            b >>= 1;
        }

        return result;
    }
}
