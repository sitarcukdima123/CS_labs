"""
Helper for Laboratory Work No. 6: hash of the Lab 2 message, in hex and decimal,
for hash functions that Wolfram's Hash[] does not support.

Usage:  python hash_value.py message_V1.txt <k>
        k = your number in the group list; the script shows the hash for Task 2 and Task 3.
"""
import hashlib
import sys

LIST_TASK2 = ["MD4", "MD5", "MD2", "MD6-128", "MD6-256", "MD6-512", "SHA-1", "SHA-224",
              "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
              "RipeMD-128", "RipeMD-160", "RipeMD-256", "RipeMD-320", "Whirlpool", "NTLM",
              "Haval192,3", "Haval224,4", "Haval256,4"]
LIST_TASK3 = ["NTLM", "MD4", "MD5", "MD2", "MD6-128", "MD6-256", "MD6-512", "SHA-1",
              "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384",
              "SHA3-512", "RipeMD-128", "RipeMD-160", "RipeMD-256", "RipeMD-320", "Whirlpool",
              "Haval192,3", "Haval224,4", "Haval256,4"]


def md4(data):
    """Pure-Python MD4 (RFC 1320); hashlib often lacks it in new OpenSSL versions."""
    import struct
    def f(x, y, z): return (x & y) | (~x & z)
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    def h(x, y, z): return x ^ y ^ z
    def rol(v, s): v &= 0xFFFFFFFF; return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF
    msg = bytearray(data)
    bit_len = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[off:off + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in [0, 4, 8, 12]:
            a = rol(a + f(b, c, d) + X[i], 3); d = rol(d + f(a, b, c) + X[i + 1], 7)
            c = rol(c + f(d, a, b) + X[i + 2], 11); b = rol(b + f(c, d, a) + X[i + 3], 19)
        for i in [0, 1, 2, 3]:
            a = rol(a + g(b, c, d) + X[i] + 0x5A827999, 3); d = rol(d + g(a, b, c) + X[i + 4] + 0x5A827999, 5)
            c = rol(c + g(d, a, b) + X[i + 8] + 0x5A827999, 9); b = rol(b + g(c, d, a) + X[i + 12] + 0x5A827999, 13)
        for i in [0, 2, 1, 3]:
            a = rol(a + h(b, c, d) + X[i] + 0x6ED9EBA1, 3); d = rol(d + h(a, b, c) + X[i + 8] + 0x6ED9EBA1, 9)
            c = rol(c + h(d, a, b) + X[i + 4] + 0x6ED9EBA1, 11); b = rol(b + h(c, d, a) + X[i + 12] + 0x6ED9EBA1, 15)
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d).hex()


def compute(name, data, text):
    simple = {"MD5": "md5", "SHA-1": "sha1", "SHA-224": "sha224", "SHA-256": "sha256",
              "SHA-384": "sha384", "SHA-512": "sha512", "SHA3-224": "sha3_224",
              "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512"}
    if name in simple:
        return hashlib.new(simple[name], data).hexdigest()
    if name == "MD4":
        return md4(data)
    if name == "NTLM":                       # NTLM = MD4 of the UTF-16LE encoded text
        return md4(text.encode("utf-16-le"))
    if name in ("RipeMD-160", "Whirlpool"):
        try:
            return hashlib.new({"RipeMD-160": "ripemd160", "Whirlpool": "whirlpool"}[name], data).hexdigest()
        except ValueError:
            pass
    return None


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else input("Message file (from Lab 2): ").strip()
    k = int(sys.argv[2] if len(sys.argv) > 2 else input("Your number in the group list k: "))
    with open(path, encoding="utf-8") as f:
        text = f.read()
    data = text.encode("utf-8")
    i = k % 24 + 1
    for task, lst in (("Task 2 (RSA)", LIST_TASK2), ("Task 3 (ElGamal)", LIST_TASK3)):
        name = lst[i - 1]
        hx = compute(name, data, text)
        print(f"{task}: i = ({k} mod 24) + 1 = {i} -> {name}")
        if hx is None:
            print("   not available offline - use an online calculator on the same file "
                  "(e.g. emn178.github.io/online-tools) and paste the hex into the notebook.")
        else:
            print(f"   hex     = {hx}")
            print(f"   decimal = {int(hx, 16)}")


if __name__ == "__main__":
    main()
