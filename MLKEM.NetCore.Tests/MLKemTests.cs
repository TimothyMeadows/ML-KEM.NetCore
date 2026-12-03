using System.Security.Cryptography;
using MLKEM.NetCore;

namespace MLKEM.NetCore.Tests;

public class MLKemTests
{
    [Theory]
    [InlineData(MLKemParameterSet.MLKem512)]
    [InlineData(MLKemParameterSet.MLKem768)]
    [InlineData(MLKemParameterSet.MLKem1024)]
    public void EncapsulationRoundTrip(MLKemParameterSet set)
    {
        var kem = new MLKem(set);
        Span<byte> d = stackalloc byte[32];
        Span<byte> z = stackalloc byte[32];
        Span<byte> m = stackalloc byte[32];

        for (var i = 0; i < 32; i++)
        {
            d[i] = (byte)i;
            z[i] = (byte)(i + 32);
            m[i] = (byte)(255 - i);
        }

        var keyPair = kem.GenerateKeyPair(d, z);
        using (keyPair.SecretKey)
        {
            var sk = keyPair.SecretKey.Read().AsSpan(0, kem.SecretKeyBytes).ToArray();
            var encapsulation = kem.EncapsulateDeterministic(keyPair.PublicKey, m);
            using (encapsulation.SharedSecret)
            {
                var ss1 = encapsulation.SharedSecret.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
                using var ss2Pinned = kem.Decapsulate(sk, encapsulation.CipherText);
                var ss2 = ss2Pinned.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
                Assert.Equal(ss1, ss2);
            }
        }
    }

    [Fact]
    public void SecurePinnedApisRoundTrip()
    {
        var kem = new MLKem(MLKemParameterSet.MLKem768);

        var keyPair = kem.GenerateKeyPair();
        using (keyPair.SecretKey)
        {
            var sk = keyPair.SecretKey.Read();
            var encapsulation = kem.Encapsulate(keyPair.PublicKey);
            using (encapsulation.SharedSecret)
            {
                var ss1 = encapsulation.SharedSecret.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
                using var pinnedSs2 = kem.Decapsulate(sk.AsSpan(0, kem.SecretKeyBytes), encapsulation.CipherText);
                var ss2 = pinnedSs2.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
                Assert.Equal(ss1, ss2);
            }
        }
    }

    [Fact]
    public void AliceAndBobDeriveSameSharedSecret()
    {
        var kem = new MLKem(MLKemParameterSet.MLKem768);

        var aliceKeyPair = kem.GenerateKeyPair();
        using (aliceKeyPair.SecretKey)
        {
            var bobEncapsulation = kem.Encapsulate(aliceKeyPair.PublicKey);
            using (bobEncapsulation.SharedSecret)
            {
                var aliceSecretKey = aliceKeyPair.SecretKey.Read().AsSpan(0, kem.SecretKeyBytes);
                using var aliceSharedSecretPinned = kem.Decapsulate(aliceSecretKey, bobEncapsulation.CipherText);

                var bobSharedSecret = bobEncapsulation.SharedSecret.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
                var aliceSharedSecret = aliceSharedSecretPinned.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();

                Assert.True(CryptographicOperations.FixedTimeEquals(bobSharedSecret, aliceSharedSecret));
            }
        }
    }

    [Fact]
    public void DecapsulationRejectsTamperedCiphertext()
    {
        var kem = new MLKem(MLKemParameterSet.MLKem512);
        var keyPair = kem.GenerateKeyPair();
        using (keyPair.SecretKey)
        {
            var sk = keyPair.SecretKey.Read().AsSpan(0, kem.SecretKeyBytes).ToArray();
            var encapsulation = kem.Encapsulate(keyPair.PublicKey);
            using (encapsulation.SharedSecret)
            {
                encapsulation.CipherText[0] ^= 0x01;

                using var tampered = kem.Decapsulate(sk, encapsulation.CipherText);
                var ss1 = encapsulation.SharedSecret.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
                var ss2 = tampered.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();

                Assert.False(CryptographicOperations.FixedTimeEquals(ss1, ss2));
            }
        }
    }

    [Fact]
    public void Fips203IndependentAnchor_MLKEM512()
    {
        var kem = new MLKem(MLKemParameterSet.MLKem512);
        var d = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var z = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        var m = Enumerable.Range(64, 32).Select(i => (byte)i).ToArray();

        var keyPair = kem.GenerateKeyPair(d, z);
        using (keyPair.SecretKey)
        {
            var sk = keyPair.SecretKey.Read().AsSpan(0, kem.SecretKeyBytes).ToArray();
            var encapsulation = kem.EncapsulateDeterministic(keyPair.PublicKey, m);
            using (encapsulation.SharedSecret)
            {
                var ss1 = encapsulation.SharedSecret.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
                using var ss2Pinned = kem.Decapsulate(sk, encapsulation.CipherText);
                var ss2 = ss2Pinned.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();

                Assert.Equal("3AE268DCCC5456AC0D0F9B39257DC48FE081383B97C400512D712B739762DAEE", Convert.ToHexString(Sha256(keyPair.PublicKey)));
                Assert.Equal("17FB29B8C4BAF74FB81EEA15FFD583B3E37F5A5B8DCF6DB96C72C3B3751D6F17", Convert.ToHexString(Sha256(sk)));
                Assert.Equal("81EFE667826848514DCAE46FC10CFD34F7B95ED6900E094F727C9E7CCCC34DF2", Convert.ToHexString(Sha256(encapsulation.CipherText)));
                Assert.Equal("14CACE3E48771B316676AFAD2CFCFE8488DAAA4FAD954E57236CAA3F24A42CF7", Convert.ToHexString(ss1));
                Assert.Equal(ss1, ss2);
            }
        }
    }

    private static byte[] Sha256(byte[] input) => SHA256.HashData(input);

}


public class MLKemSimdTests
{
    [Fact]
    public void ScalarAndVectorizedModesProduceIdenticalOutputs()
    {
        var kem = new MLKem(MLKemParameterSet.MLKem768);
        var d = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();
        var z = Enumerable.Range(0, 32).Select(i => (byte)(255 - i)).ToArray();
        var m = Enumerable.Range(0, 32).Select(i => (byte)(i * 3)).ToArray();

        var originalMode = MLKem.SimdExecutionMode;
        try
        {
            MLKem.SimdExecutionMode = MLKem.SimdMode.ForceDisabled;
            var scalarKeys = kem.GenerateKeyPair(d, z);
            using var scalarSecretPinned = scalarKeys.SecretKey;
            var scalarSecret = scalarSecretPinned.Read().AsSpan(0, kem.SecretKeyBytes).ToArray();
            var scalarEncapsulation = kem.EncapsulateDeterministic(scalarKeys.PublicKey, m);
            using var scalarSharedPinned = scalarEncapsulation.SharedSecret;
            var scalarSharedSecret = scalarSharedPinned.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
            using var scalarShared = kem.Decapsulate(scalarSecret, scalarEncapsulation.CipherText);
            var scalarSharedDecapsulated = scalarShared.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();

            MLKem.SimdExecutionMode = MLKem.SimdMode.ForceEnabled;
            var simdKeys = kem.GenerateKeyPair(d, z);
            using var simdSecretPinned = simdKeys.SecretKey;
            var simdSecret = simdSecretPinned.Read().AsSpan(0, kem.SecretKeyBytes).ToArray();
            var simdEncapsulation = kem.EncapsulateDeterministic(simdKeys.PublicKey, m);
            using var simdSharedPinned = simdEncapsulation.SharedSecret;
            var simdSharedSecret = simdSharedPinned.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();
            using var simdShared = kem.Decapsulate(simdSecret, simdEncapsulation.CipherText);
            var simdSharedDecapsulated = simdShared.Read().AsSpan(0, kem.SharedSecretBytes).ToArray();

            Assert.Equal(scalarKeys.PublicKey, simdKeys.PublicKey);
            Assert.Equal(scalarSecret, simdSecret);
            Assert.Equal(scalarEncapsulation.CipherText, simdEncapsulation.CipherText);
            Assert.Equal(scalarSharedSecret, simdSharedSecret);
            Assert.Equal(scalarSharedSecret, scalarSharedDecapsulated);
            Assert.Equal(simdSharedSecret, simdSharedDecapsulated);
            Assert.Equal(scalarSharedDecapsulated, simdSharedDecapsulated);
        }
        finally
        {
            MLKem.SimdExecutionMode = originalMode;
        }
    }
}
