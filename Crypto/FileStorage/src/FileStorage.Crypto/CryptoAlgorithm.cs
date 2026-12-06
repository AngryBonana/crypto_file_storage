namespace FileStorage.Crypto;

public enum CryptoAlgorithm : byte
{
    Camellia = 1,
    Loki97 = 2
}

public enum CryptoMode : byte
{
    Ecb = 0,
    Cbc = 1,
    Pcbc = 2,
    Cfb = 3,
    Ofb = 4,
    Ctr = 5,
    RandomDelta = 6
}

public enum CryptoPadding : byte
{
    Zeros = 0,
    AnsiX923 = 1,
    Pkcs7 = 2,
    Iso10126 = 3
}
