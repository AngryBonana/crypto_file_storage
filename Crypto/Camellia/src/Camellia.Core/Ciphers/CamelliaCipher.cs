using Camellia.Core.Abstractions;
using Camellia.Core.KeySchedule;
using Camellia.Core.Rounds;

namespace Camellia.Core.Ciphers;

public sealed class CamelliaCipher : ISymmetricCipher
{
    private const int BlockSize = 16;
    private const int FlInterval = 6;

    private readonly CamelliaKeyScheduler _keyScheduler = new();

    private byte[][] _encryptKeys = Array.Empty<byte[]>();
    private byte[][] _decryptKeys = Array.Empty<byte[]>();
    private int _rounds;

    public int BlockSizeBytes => BlockSize;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        byte[][] keys = _keyScheduler.GenerateRoundKeys(key);
        int rounds = key.Length == 16 ? 18 : 24;

        _encryptKeys = keys;
        _decryptKeys = CreateDecryptKeys(keys, rounds);
        _rounds = rounds;
    }

    public byte[] Encrypt(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        EnsureKeySet();
        ValidateBlock(block);

        return ProcessBlock(block, _encryptKeys);
    }

    public byte[] Decrypt(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        EnsureKeySet();
        ValidateBlock(block);

        return ProcessBlock(block, _decryptKeys);
    }

    private byte[] ProcessBlock(byte[] block, byte[][] keys)
    {
        byte[] whitened = CamelliaBlock.Xor(block, CamelliaBlock.Combine(keys[0], keys[1]));
        (byte[] left, byte[] right) = CamelliaBlock.Split(whitened);

        int roundKeyIndex = 2;
        int flKeyIndex = 2 + _rounds;

        for (int round = 0; round < _rounds; round++)
        {
            byte[] f = CamelliaRoundFunction.F(left, keys[roundKeyIndex++]);
            byte[] newLeft = CamelliaBlock.Xor(right, f);

            right = left;
            left = newLeft;

            if ((round + 1) % FlInterval == 0 && round + 1 < _rounds)
            {
                left = CamelliaRoundFunction.FL(left, keys[flKeyIndex++]);
                right = CamelliaRoundFunction.FLInv(right, keys[flKeyIndex++]);
            }
        }

        byte[] result = CamelliaBlock.Combine(right, left);
        return CamelliaBlock.Xor(result, CamelliaBlock.Combine(keys[^2], keys[^1]));
    }

    private static byte[][] CreateDecryptKeys(byte[][] encryptKeys, int rounds)
    {
        int flCount = encryptKeys.Length - rounds - 4;

        byte[][] keys = new byte[encryptKeys.Length][];
        keys[0] = encryptKeys[^2];
        keys[1] = encryptKeys[^1];

        for (int i = 0; i < rounds; i++)
            keys[2 + i] = encryptKeys[2 + rounds - 1 - i];

        for (int layer = 0; layer < flCount / 2; layer++)
        {
            int source = 2 + rounds + (flCount / 2 - 1 - layer) * 2;

            keys[2 + rounds + layer * 2] = encryptKeys[source + 1];
            keys[2 + rounds + layer * 2 + 1] = encryptKeys[source];
        }

        keys[^2] = encryptKeys[0];
        keys[^1] = encryptKeys[1];

        return keys;
    }

    private void EnsureKeySet()
    {
        if (_encryptKeys.Length == 0)
            throw new InvalidOperationException("Ключ не установлен. Вызовите SetKey перед использованием.");
    }

    private void ValidateBlock(byte[] block)
    {
        if (block.Length != BlockSize)
            throw new ArgumentException($"Длина блока должна быть {BlockSize} байт.", nameof(block));
    }
}
