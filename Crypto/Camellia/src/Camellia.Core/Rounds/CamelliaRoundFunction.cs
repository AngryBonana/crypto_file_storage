using Camellia.Core.Abstractions;

namespace Camellia.Core.Rounds;

public sealed class CamelliaRoundFunction : IRoundFunction
{
    private static readonly byte[] S1 =
    {
        0x70, 0x82, 0x2C, 0xEC, 0xB3, 0x27, 0xC0, 0xE5, 0xE4, 0x85, 0x57, 0x35, 0xEA, 0x0C, 0xAE, 0x41,
        0x23, 0xEF, 0x6B, 0x93, 0x45, 0x19, 0xA5, 0x21, 0xED, 0x0E, 0x4F, 0x4E, 0x1D, 0x65, 0x92, 0xBD,
        0x86, 0xB8, 0xAF, 0x8F, 0x7C, 0xEB, 0x1F, 0xCE, 0x3E, 0x30, 0xDC, 0x5F, 0x5E, 0xC5, 0x0B, 0x1A,
        0xA6, 0xE1, 0x39, 0xCA, 0xD5, 0x47, 0x5D, 0x3D, 0xD9, 0x01, 0x5A, 0xD6, 0x51, 0x56, 0x6C, 0x4D,
        0x8B, 0x0D, 0x9A, 0x66, 0xFB, 0xCC, 0xB0, 0x2D, 0x74, 0x12, 0x2B, 0x20, 0xF0, 0xB1, 0x84, 0x99,
        0xDF, 0x4C, 0xCB, 0xC2, 0x34, 0x7E, 0x76, 0x05, 0x6D, 0xB7, 0xA9, 0x31, 0xD1, 0x17, 0x04, 0xD7,
        0x14, 0x58, 0x3A, 0x61, 0xDE, 0x1B, 0x11, 0x1C, 0x32, 0x0F, 0x9C, 0x16, 0x53, 0x18, 0xF2, 0x22,
        0xFE, 0x44, 0xCF, 0xB2, 0xC3, 0xB5, 0x7A, 0x91, 0x24, 0x08, 0xE8, 0xA8, 0x60, 0xFC, 0x69, 0x50,
        0xAA, 0xD0, 0xA0, 0x7D, 0xA1, 0x89, 0x62, 0x97, 0x54, 0x5B, 0x1E, 0x95, 0xE0, 0xFF, 0x64, 0xD2,
        0x10, 0xC4, 0x00, 0x48, 0xA3, 0xF7, 0x75, 0xDB, 0x8A, 0x03, 0xE6, 0xDA, 0x09, 0x3F, 0xDD, 0x94,
        0x87, 0x5C, 0x83, 0x02, 0xCD, 0x4A, 0x90, 0x33, 0x73, 0x67, 0xF6, 0xF3, 0x9D, 0x7F, 0xBF, 0xE2,
        0x52, 0x9B, 0xD8, 0x26, 0xC8, 0x37, 0xC6, 0x3B, 0x81, 0x96, 0x6F, 0x4B, 0x13, 0xBE, 0x63, 0x2E,
        0xE9, 0x79, 0xA7, 0x8C, 0x9F, 0x6E, 0xBC, 0x8E, 0x29, 0xF5, 0xF9, 0xB6, 0x2F, 0xFD, 0xB4, 0x59,
        0x78, 0x98, 0x06, 0x6A, 0xE7, 0x46, 0x71, 0xBA, 0xD4, 0x25, 0xAB, 0x42, 0x88, 0xA2, 0x8D, 0xFA,
        0x72, 0x07, 0xB9, 0x55, 0xF8, 0xEE, 0xAC, 0x0A, 0x36, 0x49, 0x2A, 0x68, 0x3C, 0x38, 0xF1, 0xA4,
        0x40, 0x28, 0xD3, 0x7B, 0xBB, 0xC9, 0x43, 0xC1, 0x15, 0xE3, 0xAD, 0xF4, 0x77, 0xC7, 0x80, 0x9E
    };

    public byte[] Transform(byte[] block, byte[] roundKey) => F(block, roundKey);

    public static byte[] F(byte[] block, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(roundKey);

        if (block.Length != 8)
            throw new ArgumentException("Длина блока должна быть 8 байт.", nameof(block));
        if (roundKey.Length != 8)
            throw new ArgumentException("Длина ключа должна быть 8 байт.", nameof(roundKey));

        byte[] substituted = Substitute(CamelliaBlock.Xor(block, roundKey));
        return P(substituted);
    }

    public static byte[] FL(byte[] block, byte[] key)
    {
        ValidateFlInput(block, key);

        uint left = ReadUInt32(block, 0);
        uint right = ReadUInt32(block, 4);
        uint keyLeft = ReadUInt32(key, 0);
        uint keyRight = ReadUInt32(key, 4);

        right ^= RotateLeft(left & keyLeft);
        left ^= right | keyRight;

        byte[] result = new byte[8];
        WriteUInt32(result, 0, left);
        WriteUInt32(result, 4, right);
        return result;
    }

    public static byte[] FLInv(byte[] block, byte[] key)
    {
        ValidateFlInput(block, key);

        uint left = ReadUInt32(block, 0);
        uint right = ReadUInt32(block, 4);
        uint keyLeft = ReadUInt32(key, 0);
        uint keyRight = ReadUInt32(key, 4);

        left ^= right | keyRight;
        right ^= RotateLeft(left & keyLeft);

        byte[] result = new byte[8];
        WriteUInt32(result, 0, left);
        WriteUInt32(result, 4, right);
        return result;
    }

    private static byte[] Substitute(byte[] value)
    {
        return new[]
        {
            S1[value[0]],
            S2(value[1]),
            S3(value[2]),
            S4(value[3]),
            S2(value[4]),
            S3(value[5]),
            S4(value[6]),
            S1[value[7]]
        };
    }

    private static byte[] P(byte[] s)
    {
        return new[]
        {
            (byte)(s[0] ^ s[2] ^ s[3] ^ s[5] ^ s[6] ^ s[7]),
            (byte)(s[0] ^ s[1] ^ s[3] ^ s[4] ^ s[6] ^ s[7]),
            (byte)(s[0] ^ s[1] ^ s[2] ^ s[4] ^ s[5] ^ s[7]),
            (byte)(s[1] ^ s[2] ^ s[3] ^ s[4] ^ s[5] ^ s[6]),
            (byte)(s[0] ^ s[1] ^ s[5] ^ s[6] ^ s[7]),
            (byte)(s[1] ^ s[2] ^ s[4] ^ s[6] ^ s[7]),
            (byte)(s[2] ^ s[3] ^ s[4] ^ s[5] ^ s[7]),
            (byte)(s[0] ^ s[3] ^ s[4] ^ s[5] ^ s[6])
        };
    }

    private static byte S2(byte value) => RotateLeft(S1[value], 1);

    private static byte S3(byte value) => RotateLeft(S1[value], 7);

    private static byte S4(byte value) => S1[RotateLeft(value, 1)];

    private static byte RotateLeft(byte value, int bits) =>
        (byte)((value << bits) | (value >> (8 - bits)));

    private static uint RotateLeft(uint value) => (value << 1) | (value >> 31);

    private static uint ReadUInt32(byte[] data, int offset) =>
        ((uint)data[offset] << 24) |
        ((uint)data[offset + 1] << 16) |
        ((uint)data[offset + 2] << 8) |
        data[offset + 3];

    private static void WriteUInt32(byte[] data, int offset, uint value)
    {
        data[offset] = (byte)(value >> 24);
        data[offset + 1] = (byte)(value >> 16);
        data[offset + 2] = (byte)(value >> 8);
        data[offset + 3] = (byte)value;
    }

    private static void ValidateFlInput(byte[] block, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(key);

        if (block.Length != 8)
            throw new ArgumentException("Длина блока должна быть 8 байт.", nameof(block));
        if (key.Length != 8)
            throw new ArgumentException("Длина ключа должна быть 8 байт.", nameof(key));
    }
}
