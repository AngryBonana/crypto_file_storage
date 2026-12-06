using LOKI97.Core.Abstractions;
using LOKI97.Core.Rounds;

namespace LOKI97.Core.KeySchedule;

public sealed class Loki97KeyScheduler : IKeyScheduler
{
    private const int SubKeyCount = 48;
    private const ulong Delta = 0x9E3779B97F4A7C15UL;

    public byte[][] GenerateRoundKeys(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Ключ должен иметь длину 16, 24 или 32 байта.", nameof(key));

        ulong k4 = Loki97Word.Read(key, 0);
        ulong k3 = Loki97Word.Read(key, 8);
        ulong k2;
        ulong k1;

        if (key.Length == 16)
        {
            k2 = Loki97RoundFunction.F(k3, k4);
            k1 = Loki97RoundFunction.F(k4, k3);
        }
        else
        {
            k2 = Loki97Word.Read(key, 16);
            k1 = key.Length == 24
                ? Loki97RoundFunction.F(k4, k3)
                : Loki97Word.Read(key, 24);
        }

        byte[][] roundKeys = new byte[SubKeyCount][];
        ulong delta = Delta;

        for (int i = 0; i < SubKeyCount; i++)
        {
            ulong f = Loki97RoundFunction.F(k1 + k3 + delta, k2);
            ulong subKey = k4 ^ f;

            roundKeys[i] = Loki97Word.ToBytes(subKey);

            k4 = k3;
            k3 = k2;
            k2 = k1;
            k1 = subKey;

            delta += Delta;
        }

        return roundKeys;
    }
}
