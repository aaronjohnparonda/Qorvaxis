using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Qorvaxis.Core.Devices;

/// <summary>
/// Encrypts device passwords with Windows DPAPI before they are saved to disk.
/// </summary>
/// <remarks>
/// Security concept: credentials at rest. DPAPI ties the encryption key to your Windows
/// account, so the saved file is useless if copied to another PC or read by another user.
/// Storing passwords in plain text in a config file is one of the most common findings in
/// real security audits.
/// </remarks>
public static class SecretProtector
{
    private const int CryptProtectUiForbidden = 0x1;
    private const string DpapiPrefix = "dpapi:";
    private const string InsecurePrefix = "plain:"; // only used when not on Windows (unit tests on Linux)

    public static string Protect(string secret)
    {
        if (string.IsNullOrEmpty(secret))
        {
            return string.Empty;
        }

        byte[] data = Encoding.UTF8.GetBytes(secret);
        try
        {
            return OperatingSystem.IsWindows()
                ? DpapiPrefix + Convert.ToBase64String(ProtectWindows(data))
                : InsecurePrefix + Convert.ToBase64String(data);
        }
        finally
        {
            Array.Clear(data);
        }
    }

    public static string Unprotect(string stored)
    {
        if (string.IsNullOrEmpty(stored))
        {
            return string.Empty;
        }

        if (stored.StartsWith(DpapiPrefix, StringComparison.Ordinal))
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("This password was encrypted with Windows DPAPI.");
            }

            byte[] clear = UnprotectWindows(Convert.FromBase64String(stored[DpapiPrefix.Length..]));
            try
            {
                return Encoding.UTF8.GetString(clear);
            }
            finally
            {
                Array.Clear(clear);
            }
        }

        if (stored.StartsWith(InsecurePrefix, StringComparison.Ordinal))
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(stored[InsecurePrefix.Length..]));
        }

        throw new FormatException("Unrecognized protected value.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Size;
        public IntPtr Data;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DataBlob dataIn, string? description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectData(
        ref DataBlob dataIn, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob dataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [SupportedOSPlatform("windows")]
    private static byte[] ProtectWindows(byte[] data) => Transform(data, protect: true);

    [SupportedOSPlatform("windows")]
    private static byte[] UnprotectWindows(byte[] data) => Transform(data, protect: false);

    [SupportedOSPlatform("windows")]
    private static byte[] Transform(byte[] data, bool protect)
    {
        var input = new DataBlob { Size = data.Length, Data = Marshal.AllocHGlobal(data.Length) };
        var output = new DataBlob();
        try
        {
            Marshal.Copy(data, 0, input.Data, data.Length);
            bool ok = protect
                ? CryptProtectData(ref input, "Qorvaxis", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, ref output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, ref output);
            if (!ok)
            {
                throw new InvalidOperationException(
                    $"Windows could not {(protect ? "encrypt" : "decrypt")} the password (error {Marshal.GetLastWin32Error()}).");
            }

            byte[] result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, output.Size);
            return result;
        }
        finally
        {
            // Wipe the plain-text copy in unmanaged memory before freeing it.
            for (int i = 0; i < data.Length; i++)
            {
                Marshal.WriteByte(input.Data, i, 0);
            }

            Marshal.FreeHGlobal(input.Data);
            if (output.Data != IntPtr.Zero)
            {
                LocalFree(output.Data);
            }
        }
    }
}
