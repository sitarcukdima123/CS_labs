(* =====================================================================
   Laboratory Work No. 5 - Public-key cryptography (Wolfram Mathematica)
   Task 2.1 RSA, Task 2.2 ElGamal, Task 3 Diffie-Hellman for AES-256
   Run the cells one by one in a notebook; each step is commented.
   ===================================================================== *)

(* ---------- The message: m = "Nume Prenume" -> hex (ASCII) -> decimal ---------- *)
msg = "Nume Prenume";                                   (* <-- write your name and surname here *)
codes = ToCharacterCode[msg, "ASCII"]                   (* ASCII code of every character *)
mHex = StringJoin[IntegerString[codes, 16, 2]]          (* each character = 2 hex digits *)
m = FromDigits[mHex, 16]                                (* decimal representation of the message *)


(* ======================= Task 2.1 - RSA (n >= 2048 bits) ======================= *)

(* 1. Two random primes of ~1025 bits each, so that n = p q has at least 2048 bits *)
p = RandomPrime[{2^1024, 2^1025 - 1}]
q = RandomPrime[{2^1024, 2^1025 - 1}]
n = p*q
BitLength[n]                                            (* check: must be >= 2048 *)

(* 2. Euler's function phi(n) = (p-1)(q-1) *)
phi = (p - 1)*(q - 1)

(* 3. Public exponent e: 1 < e < phi, gcd(e, phi) = 1 *)
e = 65537;
GCD[e, phi]                                             (* must be 1 *)

(* 4. Private exponent d = e^-1 mod phi *)
d = PowerMod[e, -1, phi]
Mod[e*d, phi]                                           (* check: must be 1 *)

(* Public key (e, n), private key (d, n) *)

(* 5. Encryption: c = m^e mod n   (m < n) *)
m < n
c = PowerMod[m, e, n]

(* 6. Decryption: m' = c^d mod n *)
mDecRSA = PowerMod[c, d, n]
mDecRSA == m
FromCharacterCode[IntegerDigits[mDecRSA, 256]]          (* back to text *)


(* ======================= Task 2.2 - ElGamal ======================= *)

(* Given 2048-bit prime and generator *)
P = 32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928829023080573472625273554742461245741026202527916572972862706300325263428213145766931414223654220941111348629991657478268034230553086349050635557712219187890332729569696129743856241741236237225197346402691855797767976823014625397933058015226858730761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931873959143374175837826000278034973198552060607533234122603254684088120031105907484281003994966956119696956248629032338072839127039;
g = 2;
BitLength[P]                                            (* 2048 *)
PrimeQ[P]                                               (* True *)

(* 1. Key generation: private x in [2, P-2], public y = g^x mod P *)
x = RandomInteger[{2, P - 2}]
y = PowerMod[g, x, P]
(* Public key (P, g, y), private key x *)

(* 2. Encryption: random session key k in [2, P-2];
      a = g^k mod P,  b = m * y^k mod P;  ciphertext = (a, b) *)
k = RandomInteger[{2, P - 2}]
a = PowerMod[g, k, P]
b = Mod[m*PowerMod[y, k, P], P]

(* 3. Decryption: m = b * (a^x)^-1 mod P = b * a^(P-1-x) mod P *)
mDecElG = Mod[b*PowerMod[a, P - 1 - x, P], P]
mDecElG == m
FromCharacterCode[IntegerDigits[mDecElG, 256]]


(* ======================= Task 3 - Diffie-Hellman key exchange ======================= *)
(* Alisa and Bob agree publicly on P and g (given above). *)

(* 1. Secret numbers, chosen at random in [2, P-2] *)
aSecret = RandomInteger[{2, P - 2}]                     (* Alisa's secret *)
bSecret = RandomInteger[{2, P - 2}]                     (* Bob's secret *)

(* 2. Public values sent over the open channel *)
A = PowerMod[g, aSecret, P]                             (* Alisa -> Bob *)
B = PowerMod[g, bSecret, P]                             (* Bob -> Alisa *)

(* 3. Each side computes the common secret *)
KAlisa = PowerMod[B, aSecret, P]                        (* = g^(ab) mod P *)
KBob = PowerMod[A, bSecret, P]                          (* = g^(ab) mod P *)
KAlisa == KBob                                          (* True *)

(* 4. AES needs a 256-bit key. The shared secret has ~2048 bits, so we derive
      the key by hashing it with SHA-256 (output = exactly 256 bits). *)
secretBytes = ByteArray[IntegerDigits[KAlisa, 256]];
aesKeyHex = Hash[secretBytes, "SHA256", "HexString"]
StringLength[aesKeyHex]*4                               (* 256 bits *)
aesKey = FromDigits[aesKeyHex, 16]                      (* the same key in decimal *)

(* Alternative (simpler) derivation: keep the last 256 bits of the secret *)
aesKeyAlt = Mod[KAlisa, 2^256];
IntegerString[aesKeyAlt, 16, 64]
