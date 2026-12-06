namespace Camellia.Core.Abstractions;
 

public interface IKeyScheduler
{

    byte[][] GenerateRoundKeys(byte[] key);
}
