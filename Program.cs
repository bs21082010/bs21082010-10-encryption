using System;
using System.Text;
using System.Security.Cryptography;
using System.Linq;

class CryptoDemo
{
    // --- Caesar ---
    public static string CaesarEncrypt(string text, int shift)
    {
        var outp = new StringBuilder();
        foreach (char ch in text)
        {
            if (ch >= 'a' && ch <= 'z') outp.Append((char)((((ch - 'a' + shift) % 26) + 26) % 26 + 'a'));
            else if (ch >= 'A' && ch <= 'Z') outp.Append((char)((((ch - 'A' + shift) % 26) + 26) % 26 + 'A'));
            else outp.Append(ch);
        }
        return outp.ToString();
    }
    public static string CaesarDecrypt(string text, int shift) => CaesarEncrypt(text, -shift);

    // --- XOR stream (key-derived keystream) ---
    static byte[] Keystream(byte[] key, int n)
    {
        var outp = new List<byte>(n + 32);
        ulong counter = 0;
        while (outp.Count < n)
        {
            // hashlib.sha256(key + struct.pack('>Q', counter)).digest()
            byte[] counterBytes = new byte[8];
            // big-endian ulong
            for (int i = 7; i >= 0; i--) { counterBytes[i] = (byte)(counter & 0xFF); counter = counter >> 8; }
            // restore counter (we shifted it away)
            // easier: compute separately
            counter = (ulong)(outp.Count / 32); // not right; better track separately
            break;
        }
        // redo properly
        outp.Clear();
        counter = 0;
        while (outp.Count < n)
        {
            byte[] c = PackBigEndianU64(counter);
            byte[] data = new byte[key.Length + c.Length];
            Buffer.BlockCopy(key, 0, data, 0, key.Length);
            Buffer.BlockCopy(c, 0, data, key.Length, c.Length);
            byte[] digest = SHA256.HashData(data);
            outp.AddRange(digest);
            counter++;
        }
        return outp.Take(n).ToArray();
    }

    static byte[] PackBigEndianU64(ulong v)
    {
        var b = new byte[8];
        for (int i = 7; i >= 0; i--) { b[i] = (byte)(v & 0xFF); v >>= 8; }
        return b;
    }

    public static byte[] XorCrypt(byte[] data, byte[] key)
    {
        var ks = Keystream(key, data.Length);
        var res = new byte[data.Length];
        for (int i = 0; i < data.Length; i++) res[i] = (byte)(data[i] ^ ks[i]);
        return res;
    }

    // --- Tiny Feistel block cipher (64-bit block, 4 rounds) ---
    static uint F(uint roundKey, uint right)
    {
        uint x = (right ^ roundKey) & 0xFFFFFFFFu;
        x = (x * 0x5bd1e995u) & 0xFFFFFFFFu;
        x ^= (x >> 15);
        return x & 0xFFFFFFFFu;
    }

    static uint[] KeySchedule(byte[] key, int rounds = 4)
    {
        byte[] h = SHA256.HashData(key);
        var ks = new uint[rounds];
        for (int i = 0; i < rounds; i++)
        {
            // struct.unpack('>I', h[i*4:(i+1)*4])[0]
            ks[i] = ((uint)h[i * 4] << 24) | ((uint)h[i * 4 + 1] << 16) | ((uint)h[i * 4 + 2] << 8) | (uint)h[i * 4 + 3];
        }
        return ks;
    }

    static byte[] PackBigEndianU32(uint v)
    {
        return new byte[] { (byte)((v >> 24) & 0xFF), (byte)((v >> 16) & 0xFF), (byte)((v >> 8) & 0xFF), (byte)(v & 0xFF) };
    }
    static uint UnpackBigEndianU32(byte[] b, int off)
    {
        return ((uint)b[off] << 24) | ((uint)b[off + 1] << 16) | ((uint)b[off + 2] << 8) | (uint)b[off + 3];
    }

    public static byte[] FeistelEncryptBlock(byte[] block8, byte[] key)
    {
        uint L = UnpackBigEndianU32(block8, 0);
        uint R = UnpackBigEndianU32(block8, 4);
        foreach (var rk in KeySchedule(key))
        {
            uint newL = R;
            uint newR = L ^ F(rk, R);
            L = newL; R = newR;
        }
        var outp = new byte[8];
        var lb = PackBigEndianU32(L);
        var rb = PackBigEndianU32(R);
        Buffer.BlockCopy(lb, 0, outp, 0, 4);
        Buffer.BlockCopy(rb, 0, outp, 4, 4);
        return outp;
    }

    public static byte[] FeistelDecryptBlock(byte[] block8, byte[] key)
    {
        uint L = UnpackBigEndianU32(block8, 0);
        uint R = UnpackBigEndianU32(block8, 4);
        var sched = KeySchedule(key);
        for (int i = sched.Length - 1; i >= 0; i--)
        {
            uint rk = sched[i];
            uint newL = R ^ F(rk, L);
            uint newR = L;
            L = newL; R = newR;
        }
        var outp = new byte[8];
        var lb = PackBigEndianU32(L);
        var rb = PackBigEndianU32(R);
        Buffer.BlockCopy(lb, 0, outp, 0, 4);
        Buffer.BlockCopy(rb, 0, outp, 4, 4);
        return outp;
    }

    public static byte[] Pad(byte[] data, int bs = 8)
    {
        int p = bs - (data.Length % bs);
        var outp = new byte[data.Length + p];
        Buffer.BlockCopy(data, 0, outp, 0, data.Length);
        for (int i = data.Length; i < outp.Length; i++) outp[i] = (byte)p;
        return outp;
    }

    public static byte[] Unpad(byte[] data)
    {
        if (data.Length == 0) throw new Exception("bad padding");
        int p = data[data.Length - 1];
        if (p < 1 || p > 8) throw new Exception("bad padding");
        for (int i = data.Length - p; i < data.Length; i++) if (data[i] != p) throw new Exception("bad padding");
        var outp = new byte[data.Length - p];
        Buffer.BlockCopy(data, 0, outp, 0, outp.Length);
        return outp;
    }

    public static byte[] FeistelEncrypt(byte[] data, byte[] key)
    {
        data = Pad(data, 8);
        var outp = new byte[data.Length];
        for (int i = 0; i < data.Length; i += 8)
        {
            var block = new byte[8];
            Buffer.BlockCopy(data, i, block, 0, 8);
            var enc = FeistelEncryptBlock(block, key);
            Buffer.BlockCopy(enc, 0, outp, i, 8);
        }
        return outp;
    }

    public static byte[] FeistelDecrypt(byte[] data, byte[] key)
    {
        var outp = new byte[data.Length];
        for (int i = 0; i < data.Length; i += 8)
        {
            var block = new byte[8];
            Buffer.BlockCopy(data, i, block, 0, 8);
            var dec = FeistelDecryptBlock(block, key);
            Buffer.BlockCopy(dec, 0, outp, i, 8);
        }
        return Unpad(outp);
    }

    static string ToHex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    static void Main()
    {
        string msg = "Hello, Crypto World! 123";
        // Caesar
        string c = CaesarEncrypt(msg, 7);
        Console.WriteLine("caesar enc: " + c);
        Console.WriteLine("caesar dec: " + CaesarDecrypt(c, 7));
        // XOR stream
        byte[] key = Encoding.UTF8.GetBytes("secret-key");
        byte[] ct = XorCrypt(Encoding.UTF8.GetBytes(msg), key);
        string ctHex = ToHex(ct);
        string preview = ctHex.Length > 48 ? ctHex.Substring(0, 48) : ctHex;
        Console.WriteLine("xor ct (hex): " + preview + " ...");
        Console.WriteLine("xor dec: " + Encoding.UTF8.GetString(XorCrypt(ct, key)));
        // Feistel
        byte[] ct2 = FeistelEncrypt(Encoding.UTF8.GetBytes(msg), key);
        Console.WriteLine("feistel ct (hex): " + ToHex(ct2));
        string pt2 = Encoding.UTF8.GetString(FeistelDecrypt(ct2, key));
        Console.WriteLine("feistel dec: " + pt2);
        if (pt2 != msg) throw new Exception("assertion failed");
        Console.WriteLine("Encryption demo OK (toy ciphers).");
    }
}
