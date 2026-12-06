using LOKI97.Core.Abstractions;
using LOKI97.Core.Rounds;

namespace LOKI97.Core.KeySchedule;

public sealed class Loki97KeyScheduler : IKeyScheduler
{
    private const int SubKeyCount = 48;

    private static readonly byte[] Delta = Convert.FromHexString("9E3779B97F4A7C15");

    public byte[][] GenerateRoundKeys(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Ключ должен иметь длину 16, 24 или 32 байта.", nameof(key));

        byte[] k4 = key[0..8];
        byte[] k3 = key[8..16];
        byte[] k2;
        byte[] k1;

        if (key.Length == 16)
        {
            k2 = Loki97RoundFunction.F(k3, k4);
            k1 = Loki97RoundFunction.F(k4, k3);
        }
        else
        {
            k2 = key[16..24];
            k1 = key.Length == 24
                ? Loki97RoundFunction.F(k4, k3)
                : key[24..32];
        }

        byte[][] roundKeys = new byte[SubKeyCount][];
        byte[] delta = (byte[])Delta.Clone();

        for (int i = 0; i < SubKeyCount; i++)
        {
            byte[] sum = Loki97Word.Add(Loki97Word.Add(k1, k3), delta);
            byte[] f = Loki97RoundFunction.F(sum, k2);
            byte[] subKey = Loki97Word.Xor(k4, f);

            roundKeys[i] = subKey;

            k4 = k3;
            k3 = k2;
            k2 = k1;
            k1 = subKey;

            delta = Loki97Word.Add(delta, Delta);
        }

        return roundKeys;
    }
}
