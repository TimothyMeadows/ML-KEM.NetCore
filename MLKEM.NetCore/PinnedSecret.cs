using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace MLKEM.NetCore;

/// <summary>Owns an exact-length, pinned copy of a secret and clears it on disposal.</summary>
/// <remarks>Dispose promptly. Synchronize access and disposal if sharing this object between threads.</remarks>
public sealed class PinnedSecret : IDisposable
{
    private byte[]? _buffer;
    private readonly bool _locked;

    /// <summary>Copies a secret into a new owned buffer. The caller still owns the source.</summary>
    public PinnedSecret(ReadOnlySpan<byte> source)
        : this(source, static buffer => ChangePageLock(buffer, lockPages: true))
    {
    }

    internal PinnedSecret(ReadOnlySpan<byte> source, Func<byte[], bool> tryLockPages)
    {
        Length = source.Length;
        var buffer = GC.AllocateArray<byte>(Length, pinned: true);

        try
        {
            // Finish acquiring the storage before introducing secret bytes.
            _locked = Length != 0 && tryLockPages(buffer);
            source.CopyTo(buffer);
            _buffer = buffer;
        }
        catch
        {
            Release(buffer, _locked);
            throw;
        }
    }

    /// <summary>The logical length of the secret in bytes.</summary>
    public int Length { get; }

    /// <summary>Returns the owned buffer for use during this object's lifetime.</summary>
    /// <remarks>Keep this object alive while using the buffer. Avoid using the buffer after disposal.</remarks>
    public byte[] Read()
    {
        var buffer = Volatile.Read(ref _buffer);
        ObjectDisposedException.ThrowIf(buffer is null, this);
        return buffer;
    }

    /// <summary>Creates a separate owned pinned buffer containing the same bytes.</summary>
    public PinnedSecret Clone()
    {
        var clone = new PinnedSecret(Read());
        GC.KeepAlive(this);
        return clone;
    }

    public void Dispose()
    {
        DisposeBuffer();
        GC.SuppressFinalize(this);
    }

    ~PinnedSecret() => DisposeBuffer();

    private void DisposeBuffer()
    {
        var buffer = Interlocked.Exchange(ref _buffer, null);
        if (buffer is not null)
        {
            Release(buffer, _locked);
        }
    }

    private static void Release(byte[] buffer, bool locked)
    {
        CryptographicOperations.ZeroMemory(buffer);
        if (locked)
        {
            ChangePageLock(buffer, lockPages: false);
        }
    }

    // Buffers passed here are allocated on the pinned object heap.
    private static bool ChangePageLock(byte[] buffer, bool lockPages)
    {
        var address = Marshal.UnsafeAddrOfPinnedArrayElement(buffer, 0);
        var length = (nuint)buffer.Length;

        try
        {
            if (OperatingSystem.IsWindows())
            {
                return lockPages ? VirtualLock(address, length) : VirtualUnlock(address, length);
            }

            if (OperatingSystem.IsLinux())
            {
                return (lockPages ? LinuxLock(address, length) : LinuxUnlock(address, length)) == 0;
            }

            if (OperatingSystem.IsMacOS())
            {
                return (lockPages ? MacLock(address, length) : MacUnlock(address, length)) == 0;
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            // GC pinning and zeroization remain available when OS locking is unavailable.
        }
        finally
        {
            GC.KeepAlive(buffer);
        }

        return false;
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualLock(nint address, nuint length);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualUnlock(nint address, nuint length);

    [DllImport("libc", EntryPoint = "mlock")]
    private static extern int LinuxLock(nint address, nuint length);

    [DllImport("libc", EntryPoint = "munlock")]
    private static extern int LinuxUnlock(nint address, nuint length);

    [DllImport("libSystem.B.dylib", EntryPoint = "mlock")]
    private static extern int MacLock(nint address, nuint length);

    [DllImport("libSystem.B.dylib", EntryPoint = "munlock")]
    private static extern int MacUnlock(nint address, nuint length);
}
