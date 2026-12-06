using LOKI97.Core.Abstractions;
using LOKI97.Core.BitPermutation;

namespace LOKI97.Core.Rounds;

public sealed class Loki97RoundFunction : IRoundFunction
{
    private const int S1Size = 1 << 13;
    private const int S2Size = 1 << 11;
    private const int S1Polynomial = 0x2911;
    private const int S2Polynomial = 0xAA7;

    private static readonly byte[] S1 = CreateSBox(S1Size, S1Polynomial);
    private static readonly byte[] S2 = CreateSBox(S2Size, S2Polynomial);

    private static readonly int[] ExpansionRule = CreateExpansionRule();
    private static readonly int[] PermutationRule = CreatePermutationRule();

    public byte[] Transform(byte[] block, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(roundKey);

        if (block.Length != 8)
            throw new ArgumentException("Длина блока должна быть 8 байт.", nameof(block));
        if (roundKey.Length != 8)
            throw new ArgumentException("Длина ключа должна быть 8 байт.", nameof(roundKey));

        return F(block, roundKey);
    }

    public static byte[] F(byte[] a, byte[] b)
    {
        // f(A, B) = Sb(P(Sa(E(KP(A, B)))), B).
        byte[] d = KeyedPermutation(a, b);
        byte[] expanded = BitPermuter.Permute(d, ExpansionRule, BitOrder.MsbFirst, 1);
        byte[] substituted = Substitute(expanded);
        byte[] permuted = BitPermuter.Permute(substituted, PermutationRule, BitOrder.MsbFirst, 1);

        return SubstituteWithKey(permuted, b);
    }

    private static byte[] KeyedPermutation(byte[] a, byte[] b)
    {
        byte[] result = new byte[Loki97Word.Size];

        for (int i = 0; i < 4; i++)
        {
            byte notKey = (byte)~b[i + 4];
            result[i] = (byte)((a[i] & notKey) | (a[i + 4] & b[i + 4]));
            result[i + 4] = (byte)((a[i + 4] & notKey) | (a[i] & b[i + 4]));
        }

        return result;
    }

    private static byte[] Substitute(byte[] expanded)
    {
        byte[] result = new byte[8];

        result[0] = S1[Loki97Word.GetBits(expanded, 0, 13)];
        result[1] = S2[Loki97Word.GetBits(expanded, 13, 11)];
        result[2] = S1[Loki97Word.GetBits(expanded, 24, 13)];
        result[3] = S2[Loki97Word.GetBits(expanded, 37, 11)];
        result[4] = S2[Loki97Word.GetBits(expanded, 48, 11)];
        result[5] = S1[Loki97Word.GetBits(expanded, 59, 13)];
        result[6] = S2[Loki97Word.GetBits(expanded, 72, 11)];
        result[7] = S1[Loki97Word.GetBits(expanded, 83, 13)];

        return result;
    }

    private static byte[] SubstituteWithKey(byte[] e, byte[] b)
    {
        byte[] result = new byte[8];

        result[0] = S2[e[0] | (Loki97Word.GetBits(b, 0, 3) << 8)];
        result[1] = S2[e[1] | (Loki97Word.GetBits(b, 3, 3) << 8)];
        result[2] = S1[e[2] | (Loki97Word.GetBits(b, 6, 5) << 8)];
        result[3] = S1[e[3] | (Loki97Word.GetBits(b, 11, 5) << 8)];
        result[4] = S2[e[4] | (Loki97Word.GetBits(b, 16, 3) << 8)];
        result[5] = S2[e[5] | (Loki97Word.GetBits(b, 19, 3) << 8)];
        result[6] = S1[e[6] | (Loki97Word.GetBits(b, 22, 5) << 8)];
        result[7] = S1[e[7] | (Loki97Word.GetBits(b, 27, 5) << 8)];

        return result;
    }

    private static int[] CreateExpansionRule()
    {
        // E-расширение: 96 бит из перекрывающихся групп D.
        // Нумерация битов с 1, старший бит первый.
        int[] rule = new int[96];
        int index = 0;

        AddBitRange(rule, ref index, 60, 5);
        AddBitRange(rule, ref index, 1, 8);
        AddBitRange(rule, ref index, 6, 11);
        AddBitRange(rule, ref index, 12, 13);
        AddBitRange(rule, ref index, 22, 11);
        AddBitRange(rule, ref index, 30, 11);
        AddBitRange(rule, ref index, 36, 13);
        AddBitRange(rule, ref index, 46, 11);
        AddBitRange(rule, ref index, 52, 13);

        return rule;
    }

    private static int[] CreatePermutationRule()
    {
        // P: выходной бит q берётся из входного бита 8 * (7 - q % 8) + q / 8.
        int[] rule = new int[64];

        for (int q = 0; q < rule.Length; q++)
            rule[q] = 8 * (7 - q % 8) + q / 8 + 1;

        return rule;
    }

    private static void AddBitRange(int[] rule, ref int index, int firstBit, int count)
    {
        for (int i = 0; i < count; i++)
            rule[index++] = firstBit + i;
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
