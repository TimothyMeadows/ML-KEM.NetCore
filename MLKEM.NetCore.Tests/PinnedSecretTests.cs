using System.Security.Cryptography;

namespace MLKEM.NetCore.Tests;

public class PinnedSecretTests
{
    [Theory]
    [InlineData(MLKemParameterSet.MLKem512)]
    [InlineData(MLKemParameterSet.MLKem768)]
    [InlineData(MLKemParameterSet.MLKem1024)]
    public void ReturnedKeysAndSharedSecretsHaveIndependentClones(MLKemParameterSet parameterSet)
    {
        var kem = new MLKem(parameterSet);
        var pair = kem.GenerateKeyPair();
        using var privateKey = pair.SecretKey;
        var encapsulated = kem.Encapsulate(pair.PublicKey);
        using var encapsulatedSecret = encapsulated.SharedSecret;
        using var decapsulatedSecret = kem.Decapsulate(privateKey.Read(), encapsulated.CipherText);
        AssertIndependentClone(privateKey, kem.SecretKeyBytes);
        AssertIndependentClone(encapsulatedSecret, kem.SharedSecretBytes);
        AssertIndependentClone(decapsulatedSecret, kem.SharedSecretBytes);
    }

    [Fact]
    public void FailedAcquisitionClearsTheBufferBeforePropagatingTheFailure()
    {
        byte[]? retained = null;
        var failure = new InvalidOperationException("Injected page lock failure.");
        var caught = Assert.Throws<InvalidOperationException>(() =>
            new PinnedSecret(new byte[] { 1, 2, 3 }, buffer =>
            {
                retained = buffer;
                Assert.All(buffer, value => Assert.Equal((byte)0, value));
                buffer.AsSpan().Fill(0xff);
                throw failure;
            }));

        Assert.Same(failure, caught);
        Assert.NotNull(retained);
        Assert.All(retained!, value => Assert.Equal((byte)0, value));
    }

    [Fact]
    public void EncapsulationRandomnessCannotBeSuppliedThroughThePublicApi()
    {
        Assert.Null(typeof(MLKem).GetMethod("EncapsulateDeterministic"));
        Assert.Single(typeof(MLKem).GetMethod(nameof(MLKem.Encapsulate))!.GetParameters());
    }

    private static void AssertIndependentClone(PinnedSecret original, int length)
    {
        var originalBytes = original.Read();
        var expected = originalBytes.ToArray();
        try
        {
            using var clone = original.Clone();
            var clonedBytes = clone.Read();
            Assert.Equal(length, original.Length);
            Assert.Equal(length, originalBytes.Length);
            Assert.Equal(length, clone.Length);
            Assert.NotSame(originalBytes, clonedBytes);
            Assert.Equal(expected, clonedBytes);

            original.Dispose();
            Assert.Throws<ObjectDisposedException>(() => original.Read());
            Assert.Throws<ObjectDisposedException>(() => original.Clone());
            Assert.All(originalBytes, value => Assert.Equal((byte)0, value));
            Assert.Equal(expected, clonedBytes);

            clone.Dispose();
            Assert.All(clonedBytes, value => Assert.Equal((byte)0, value));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
        }
    }
}
