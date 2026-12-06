namespace LOKI97.Core.Abstractions;
 

public interface IKeyScheduler
{

    byte[][] GenerateRoundKeys(byte[] key);
}
