using System.Runtime.InteropServices;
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
            new PinnedSecret(3, (buffer, _, _) =>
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

    [Fact]
    public void ReadReturnsAnIndependentSnapshotAndCopyToUsesTheLogicalLength()
    {
        using var secret = new PinnedSecret(new byte[] { 1, 2, 3 });
        var snapshot = secret.Read();
        snapshot[0] = 0xff;

        Span<byte> destination = stackalloc byte[] { 0, 0, 0, 0x55 };
        secret.CopyTo(destination);
        secret.Dispose();

        Assert.Equal(new byte[] { 1, 2, 3, 0x55 }, destination.ToArray());
        Assert.Equal(new byte[] { 0xff, 2, 3 }, snapshot);
    }

    [Fact]
    public void OwnersHaveDisjointPageAlignedLockRanges()
    {
        var ranges = new List<(nuint Start, nuint Size)>();
        bool Observe(byte[] buffer, int offset, int count)
        {
            var page = (nuint)Environment.SystemPageSize;
            var start = (nuint)Marshal.UnsafeAddrOfPinnedArrayElement(buffer, offset);
            Assert.Equal((nuint)0, start % page);
            Assert.Equal(0, count % Environment.SystemPageSize);
            Assert.InRange(offset + count, count, buffer.Length);
            ranges.Add((start, (nuint)count));
            return false;
        }

        using var small = new PinnedSecret(32, Observe);
        using var large = new PinnedSecret(Environment.SystemPageSize + 17, Observe);
        Assert.Equal(2, ranges.Count);
        var pageSize = (nuint)Environment.SystemPageSize;
        Assert.Equal(pageSize, ranges[0].Size);
        Assert.Equal(2 * pageSize, ranges[1].Size);
        Assert.True(ranges[0].Start + ranges[0].Size <= ranges[1].Start ||
            ranges[1].Start + ranges[1].Size <= ranges[0].Start);
    }

    [Fact]
    public void DisposingResultDisposesItsOwnedSecret()
    {
        var kem = new MLKem(MLKemParameterSet.MLKem512);
        using var keyPair = kem.GenerateKeyPair();
        using var encapsulation = kem.Encapsulate(keyPair.PublicKey);
        keyPair.Dispose();
        encapsulation.Dispose();
        Assert.Throws<ObjectDisposedException>(() => keyPair.SecretKey.Read());
        Assert.Throws<ObjectDisposedException>(() => encapsulation.SharedSecret.Read());
    }

    private static void AssertIndependentClone(PinnedSecret original, int length)
    {
        var originalBytes = original.Read();
        try
        {
            using var clone = original.Clone();
            Assert.Equal(length, original.Length);
            Assert.Equal(length, originalBytes.Length);
            Assert.Equal(length, clone.Length);
            Assert.Equal(originalBytes, clone.Read());

            original.Dispose();
            Assert.Throws<ObjectDisposedException>(() => original.Read());
            Assert.Throws<ObjectDisposedException>(() => original.Clone());
            Assert.Equal(originalBytes, clone.Read());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(originalBytes);
        }
    }
}
