namespace FileStorage.Crypto;

public class ContainerException : Exception
{
    public ContainerException(string message) : base(message)
    {
    }

    public ContainerException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

public sealed class ContainerFormatException : ContainerException
{
    public ContainerFormatException(string message) : base(message)
    {
    }

    public ContainerFormatException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

public sealed class ContainerIntegrityException : ContainerException
{
    public ContainerIntegrityException(string message) : base(message)
    {
    }

    public ContainerIntegrityException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
