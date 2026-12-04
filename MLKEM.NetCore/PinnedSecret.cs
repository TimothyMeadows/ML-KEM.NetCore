using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace MLKEM.NetCore;

/// <summary>Owns pinned storage for a secret and clears it on disposal.</summary>
/// <remarks>OS page locking is best effort. Dispose this object promptly.</remarks>
public sealed class PinnedSecret : IDisposable
{
    private readonly object _gate = new();
    private byte[]? _buffer;
    private readonly int _offset;
    private readonly int _pageBytes;
    private readonly bool _locked;

    /// <summary>Copies a secret into new owned storage. The caller still owns the source.</summary>
    public PinnedSecret(ReadOnlySpan<byte> source)
        : this(source.Length)
    {
        source.CopyTo(WritableBytes);
    }

    internal PinnedSecret(int length)
        : this(length, static (buffer, offset, count) => ChangePageLock(buffer, offset, count, lockPages: true))
    {
    }

    internal PinnedSecret(int length, Func<byte[], int, int, bool> tryLockPages)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        Length = length;

        if (length == 0)
        {
            _buffer = [];
            return;
        }

        // Reserve complete pages inside the pinned array. Even when two arrays share
        // leading or trailing padding, each locked page belongs to exactly one owner.
        var pageSize = Environment.SystemPageSize;
        _pageBytes = checked(((length - 1) / pageSize + 1) * pageSize);
        var buffer = GC.AllocateArray<byte>(checked(_pageBytes + pageSize - 1), pinned: true);
        var address = (nuint)Marshal.UnsafeAddrOfPinnedArrayElement(buffer, 0);
        var misalignment = (int)(address % (nuint)pageSize);
        _offset = (pageSize - misalignment) % pageSize;

        try
        {
            _locked = tryLockPages(buffer, _offset, _pageBytes);
            _buffer = buffer;
        }
        catch
        {
            Release(buffer);
            throw;
        }
    }

    /// <summary>The logical length of the secret in bytes.</summary>
    public int Length { get; }

    // The KEM writes into this span before transferring ownership of the result.
    internal Span<byte> WritableBytes
    {
        get
        {
            var buffer = _buffer;
            ObjectDisposedException.ThrowIf(buffer is null, this);
            return buffer.AsSpan(_offset, Length);
        }
    }

    /// <summary>Returns a copy of the secret. The caller is responsible for clearing it.</summary>
    public byte[] Read()
    {
        lock (_gate)
        {
            return WritableBytes.ToArray();
        }
    }

    /// <summary>Copies the secret to caller-owned storage, which the caller must clear.</summary>
    public void CopyTo(Span<byte> destination)
    {
        lock (_gate)
        {
            WritableBytes.CopyTo(destination);
        }
    }

    /// <summary>Creates a separate owned pinned buffer containing the same bytes.</summary>
    public PinnedSecret Clone()
    {
        lock (_gate)
        {
            return new PinnedSecret(WritableBytes);
        }
    }

    public void Dispose()
    {
        DisposeBuffer();
        GC.SuppressFinalize(this);
    }

    ~PinnedSecret()
    {
        if (_buffer is not null)
        {
            DisposeBuffer();
        }
    }

    private void DisposeBuffer()
    {
        lock (_gate)
        {
            if (_buffer is { } buffer)
            {
                _buffer = null;
                Release(buffer);
            }
        }
    }

    private void Release(byte[] buffer)
    {
        CryptographicOperations.ZeroMemory(buffer);
        if (_locked)
        {
            ChangePageLock(buffer, _offset, _pageBytes, lockPages: false);
        }
    }

    private static bool ChangePageLock(byte[] buffer, int offset, int count, bool lockPages)
    {
        var address = Marshal.UnsafeAddrOfPinnedArrayElement(buffer, offset);
        var length = (nuint)count;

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
            // The buffer remains pinned when the OS page-lock call is unavailable.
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
