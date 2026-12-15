using System.Security.Cryptography;

public class Broken
{
    private static readonly int[] SENTINEL = { 1, 2

    public byte[] Sum(byte[] data) => MD5.HashData(data);
}
