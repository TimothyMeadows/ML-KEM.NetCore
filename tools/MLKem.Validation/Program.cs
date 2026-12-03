using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using MLKEM.NetCore;

if (args.Length == 3 && args[0] == "timing")
{
    RunTiming(args[1], int.Parse(args[2], CultureInfo.InvariantCulture));
    return;
}

if (args.Length != 3 || !Enum.TryParse<MLKemParameterSet>(args[1], out var set))
{
    throw new ArgumentException("Usage: keygen|encap|decap MLKem512|MLKem768|MLKem1024 DIRECTORY, or timing CSV SAMPLES_PER_CLASS");
}

var kem = new MLKem(set);
var directory = args[2];

switch (args[0])
{
    case "keygen":
        var keys = kem.GenerateKeyPair();
        using (keys.SecretKey)
        {
            Write("managed.ek", keys.PublicKey);
            Write("managed.dk", keys.SecretKey.Read().AsSpan(0, kem.SecretKeyBytes));
        }
        break;
    case "encap":
        var encapsulated = kem.Encapsulate(Read("openssl.ek"));
        using (encapsulated.SharedSecret)
        {
            Write("managed.ct", encapsulated.CipherText);
            Write("managed.ss", encapsulated.SharedSecret.Read().AsSpan(0, kem.SharedSecretBytes));
        }
        break;
    case "decap":
        var dk = Read("managed.dk");
        try
        {
            using var result = kem.Decapsulate(dk, Read("openssl.ct"));
            Write("managed.ss", result.Read().AsSpan(0, kem.SharedSecretBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dk);
        }
        break;
    default:
        throw new ArgumentException("Unknown validation command.");
}

byte[] Read(string name) => File.ReadAllBytes(Path.Combine(directory, name));

void Write(string name, ReadOnlySpan<byte> bytes)
{
    using var file = File.Create(Path.Combine(directory, name));
    file.Write(bytes);
}

static void RunTiming(string csv, int count)
{
    if (count < 1)
    {
        throw new ArgumentOutOfRangeException(nameof(count));
    }

    Console.WriteLine($"{RuntimeInformation.FrameworkDescription}; {RuntimeInformation.OSDescription}; {RuntimeInformation.ProcessArchitecture}");
    Console.WriteLine($"Vector.IsHardwareAccelerated={Vector.IsHardwareAccelerated}; timer frequency={Stopwatch.Frequency}");
    using var output = new StreamWriter(csv);
    output.WriteLine("parameter_set,comparison,position,class,ticks");
    var random = new Random(41029);
    foreach (var set in Enum.GetValues<MLKemParameterSet>())
    {
        var kem = new MLKem(set);
        // Deterministic public test fixtures keep the workload comparable across JIT modes.
        var d = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var z = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        var m = Enumerable.Range(64, 32).Select(i => (byte)i).ToArray();
        var keys = kem.GenerateKeyPair(d, z);
        using var primary = keys.SecretKey;
        d[0] ^= 1;
        using var alternate = kem.GenerateKeyPair(d, z).SecretKey;
        var primaryKey = primary.Read().AsSpan(0, kem.SecretKeyBytes).ToArray();
        var alternateKey = primaryKey.ToArray();
        try
        {
            // Vary dkPKE while holding ek, its hash, z, and the raw ciphertext fixed.
            var dkPkeSize = kem.SecretKeyBytes - kem.PublicKeyBytes - 64;
            alternate.Read().AsSpan(0, dkPkeSize).CopyTo(alternateKey);

            var encapsulation = kem.EncapsulateDeterministic(keys.PublicKey, m);
            using var encapsulated = encapsulation.SharedSecret;
            var modified = encapsulation.CipherText.ToArray();
            modified[^1] ^= 1;

            byte Sample(string comparison, int group)
            {
                var secretComparison = comparison == "secret";
                var key = secretComparison && group == 1 ? alternateKey : primaryKey;
                var ciphertext = secretComparison || group == 1 ? modified : encapsulation.CipherText;
                using var result = kem.Decapsulate(key, ciphertext);
                return result.Read()[0];
            }

            var sink = 0;
            foreach (var comparison in new[] { "secret", "ciphertext" })
            {
                for (var i = 0; i < 1800; i++)
                {
                    sink ^= Sample(comparison, random.Next(2));
                }
                var order = Enumerable.Range(0, count * 2).Select(i => i % 2).ToArray();
                random.Shuffle(order);
                var times = new long[order.Length];
                for (var position = 0; position < order.Length; position++)
                {
                    var group = order[position];
                    var start = Stopwatch.GetTimestamp();
                    sink ^= Sample(comparison, group);
                    times[position] = Stopwatch.GetTimestamp() - start;
                }
                for (var position = 0; position < order.Length; position++)
                {
                    output.WriteLine($"{set},{comparison},{position},{order[position]},{times[position]}");
                }
            }
            GC.KeepAlive(sink);
            Console.WriteLine($"{set} measured.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(primaryKey);
            CryptographicOperations.ZeroMemory(alternateKey);
        }
    }
}
