using LOKI97.Core.Abstractions;
using LOKI97.Core.KeySchedule;
using LOKI97.Core.Rounds;

namespace LOKI97.Core.Ciphers;

public sealed class Loki97Cipher : ISymmetricCipher
{
    private const int Rounds = 16;
    private const int SubKeysPerRound = 3;

    private readonly Loki97KeyScheduler _keyScheduler = new();

    private byte[][] _encryptKeys = Array.Empty<byte[]>();
    private byte[][] _decryptKeys = Array.Empty<byte[]>();

    public int BlockSizeBytes => 16;

    public void SetKey(byte[] key)
    {
        _encryptKeys = _keyScheduler.GenerateRoundKeys(key);
        _decryptKeys = new byte[_encryptKeys.Length][];

        for (int i = 0; i < _encryptKeys.Length; i++)
            _decryptKeys[i] = _encryptKeys[_encryptKeys.Length - 1 - i];
    }

    public byte[] Encrypt(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        EnsureKeySet();
        ValidateBlock(block);

        byte[] left = block[0..8];
        byte[] right = block[8..16];

        for (int round = 0; round < Rounds; round++)
        {
            int keyIndex = round * SubKeysPerRound;
            byte[] t = Loki97Word.Add(right, _encryptKeys[keyIndex]);
            byte[] f = Loki97RoundFunction.F(t, _encryptKeys[keyIndex + 1]);
            byte[] nextRight = Loki97Word.Xor(left, f);

            left = Loki97Word.Add(t, _encryptKeys[keyIndex + 2]);
            right = nextRight;
        }

        byte[] result = new byte[BlockSizeBytes];
        Array.Copy(right, 0, result, 0, 8);
        Array.Copy(left, 0, result, 8, 8);
        return result;
    }

    public byte[] Decrypt(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        EnsureKeySet();
        ValidateBlock(block);

        byte[] left = block[0..8];
        byte[] right = block[8..16];

        for (int round = 0; round < Rounds; round++)
        {
            int keyIndex = round * SubKeysPerRound;
            byte[] t = Loki97Word.Subtract(right, _decryptKeys[keyIndex]);
            byte[] f = Loki97RoundFunction.F(t, _decryptKeys[keyIndex + 1]);
            byte[] nextRight = Loki97Word.Xor(left, f);

            left = Loki97Word.Subtract(t, _decryptKeys[keyIndex + 2]);
            right = nextRight;
        }

        byte[] result = new byte[BlockSizeBytes];
        Array.Copy(right, 0, result, 0, 8);
        Array.Copy(left, 0, result, 8, 8);
        return result;
    }

    private void EnsureKeySet()
    {
        if (_encryptKeys.Length == 0)
            throw new InvalidOperationException("Ключ не установлен. Вызовите SetKey перед использованием.");
    }

    private void ValidateBlock(byte[] block)
    {
        if (block.Length != BlockSizeBytes)
            throw new ArgumentException($"Длина блока должна быть {BlockSizeBytes} байт.", nameof(block));
    }
}
