using Camellia.Core.Abstractions;
using Camellia.Core.Rounds;

namespace Camellia.Core.KeySchedule;

public sealed class CamelliaKeyScheduler : IKeyScheduler
{
    private static readonly byte[][] Sigma =
    {
        Convert.FromHexString("A09E667F3BCC908B"),
        Convert.FromHexString("B67AE8584CAA73B2"),
        Convert.FromHexString("C6EF372FE94F82BE"),
        Convert.FromHexString("54FF53A5F1D36F1C"),
        Convert.FromHexString("10E527FADE682D1D"),
        Convert.FromHexString("B05688C2B3E6C1FD")
    };

    // Формат результата: kw1, kw2, k1..k18/24, kl1..kl4/6, kw3, kw4.
    public byte[][] GenerateRoundKeys(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Ключ должен иметь длину 16, 24 или 32 байта.", nameof(key));

        (byte[] kl, byte[] kr) = CreateKlKr(key);
        byte[] ka = CreateKa(kl, kr);

        if (key.Length == 16)
            return CreateKeys128(kl, ka);

        byte[] kb = CreateKb(ka, kr);
        return CreateKeys192Or256(kl, kr, ka, kb);
    }

    private static (byte[] Kl, byte[] Kr) CreateKlKr(byte[] key)
    {
        byte[] kl = key[..16];

        if (key.Length == 16)
            return (kl, new byte[16]);

        if (key.Length == 24)
        {
            byte[] krLeft = key[16..24];
            byte[] krRight = new byte[8];
            for (int i = 0; i < krRight.Length; i++)
                krRight[i] = (byte)~krLeft[i];

            return (kl, CamelliaBlock.Combine(krLeft, krRight));
        }

        return (kl, key[16..32]);
    }

    private static byte[] CreateKa(byte[] kl, byte[] kr)
    {
        (byte[] d1, byte[] d2) = CamelliaBlock.Split(CamelliaBlock.Xor(kl, kr));

        d2 = CamelliaBlock.Xor(d2, CamelliaRoundFunction.F(d1, Sigma[0]));
        d1 = CamelliaBlock.Xor(d1, CamelliaRoundFunction.F(d2, Sigma[1]));

        (byte[] klLeft, byte[] klRight) = CamelliaBlock.Split(kl);
        d1 = CamelliaBlock.Xor(d1, klLeft);
        d2 = CamelliaBlock.Xor(d2, klRight);

        d2 = CamelliaBlock.Xor(d2, CamelliaRoundFunction.F(d1, Sigma[2]));
        d1 = CamelliaBlock.Xor(d1, CamelliaRoundFunction.F(d2, Sigma[3]));

        return CamelliaBlock.Combine(d1, d2);
    }

    private static byte[] CreateKb(byte[] ka, byte[] kr)
    {
        (byte[] d1, byte[] d2) = CamelliaBlock.Split(CamelliaBlock.Xor(ka, kr));

        d2 = CamelliaBlock.Xor(d2, CamelliaRoundFunction.F(d1, Sigma[4]));
        d1 = CamelliaBlock.Xor(d1, CamelliaRoundFunction.F(d2, Sigma[5]));

        return CamelliaBlock.Combine(d1, d2);
    }

    private static byte[][] CreateKeys128(byte[] kl, byte[] ka)
    {
        byte[][] keys = new byte[26][];

        SetPair(keys, 0, kl, 0);
        SetPair(keys, 2, ka, 0);
        SetPair(keys, 4, kl, 15);
        SetPair(keys, 6, ka, 15);
        SetPair(keys, 8, kl, 45);

        byte[] ka45 = CamelliaBlock.RotateLeft(ka, 45);
        keys[10] = ka45[..8];

        byte[] kl60 = CamelliaBlock.RotateLeft(kl, 60);
        keys[11] = kl60[8..];

        SetPair(keys, 12, ka, 60);
        SetPair(keys, 14, kl, 94);
        SetPair(keys, 16, ka, 94);
        SetPair(keys, 18, kl, 111);
        SetPair(keys, 20, ka, 30);
        SetPair(keys, 22, kl, 77);
        SetPair(keys, 24, ka, 111);

        return keys;
    }

    private static byte[][] CreateKeys192Or256(byte[] kl, byte[] kr, byte[] ka, byte[] kb)
    {
        byte[][] keys = new byte[34][];

        SetPair(keys, 0, kl, 0);
        SetPair(keys, 2, kb, 0);
        SetPair(keys, 4, kr, 15);
        SetPair(keys, 6, ka, 15);
        SetPair(keys, 8, kb, 30);
        SetPair(keys, 10, kl, 45);
        SetPair(keys, 12, ka, 45);
        SetPair(keys, 14, kr, 60);
        SetPair(keys, 16, kb, 60);
        SetPair(keys, 18, kl, 77);
        SetPair(keys, 20, kr, 94);
        SetPair(keys, 22, ka, 94);
        SetPair(keys, 24, kl, 111);
        SetPair(keys, 26, kr, 30);
        SetPair(keys, 28, kl, 60);
        SetPair(keys, 30, ka, 77);
        SetPair(keys, 32, kb, 111);

        return keys;
    }

    private static void SetPair(byte[][] keys, int index, byte[] value, int bits)
    {
        byte[] rotated = CamelliaBlock.RotateLeft(value, bits);
        keys[index] = rotated[..8];
        keys[index + 1] = rotated[8..];
    }
}
