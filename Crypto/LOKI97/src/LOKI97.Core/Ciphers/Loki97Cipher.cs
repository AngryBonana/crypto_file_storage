using LOKI97.Core.Abstractions;
using LOKI97.Core.KeySchedule;
using LOKI97.Core.Rounds;

namespace LOKI97.Core.Ciphers;

public sealed class Loki97Cipher : ISymmetricCipher
{
    private const int Rounds = 16;
    private const int SubKeysPerRound = 3;

    private readonly Loki97KeyScheduler _keyScheduler = new();

    private ulong[] _encryptKeys = Array.Empty<ulong>();
    private ulong[] _decryptKeys = Array.Empty<ulong>();

    public int BlockSizeBytes => 16;

    public void SetKey(byte[] key)
    {
        byte[][] roundKeys = _keyScheduler.GenerateRoundKeys(key);

        _encryptKeys = new ulong[roundKeys.Length];
        for (int i = 0; i < roundKeys.Length; i++)
            _encryptKeys[i] = Loki97Word.Read(roundKeys[i], 0);

        _decryptKeys = (ulong[])_encryptKeys.Clone();
        Array.Reverse(_decryptKeys);
    }

    public byte[] Encrypt(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        EnsureKeySet();
        ValidateBlock(block);

        ulong left = Loki97Word.Read(block, 0);
        ulong right = Loki97Word.Read(block, 8);

        for (int round = 0; round < Rounds; round++)
        {
            int keyIndex = round * SubKeysPerRound;
            ulong t = right + _encryptKeys[keyIndex];
            ulong f = Loki97RoundFunction.F(t, _encryptKeys[keyIndex + 1]);
            ulong nextRight = left ^ f;

            left = t + _encryptKeys[keyIndex + 2];
            right = nextRight;
        }

        byte[] result = new byte[BlockSizeBytes];
        Loki97Word.Write(right, result, 0);
        Loki97Word.Write(left, result, 8);
        return result;
    }

    public byte[] Decrypt(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        EnsureKeySet();
        ValidateBlock(block);

        ulong left = Loki97Word.Read(block, 0);
        ulong right = Loki97Word.Read(block, 8);

        for (int round = 0; round < Rounds; round++)
        {
            int keyIndex = round * SubKeysPerRound;
            ulong t = right - _decryptKeys[keyIndex];
            ulong f = Loki97RoundFunction.F(t, _decryptKeys[keyIndex + 1]);
            ulong nextRight = left ^ f;

            left = t - _decryptKeys[keyIndex + 2];
            right = nextRight;
        }

        byte[] result = new byte[BlockSizeBytes];
        Loki97Word.Write(right, result, 0);
        Loki97Word.Write(left, result, 8);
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
