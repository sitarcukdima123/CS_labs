(* =====================================================================
   Laboratory Work No. 6 - Hash functions and digital signatures (Wolfram)
   Task 2: RSA signature (n >= 3072 bits)
   Task 3: ElGamal signature (given p, g = 2)
   Message m = the text decrypted in Laboratory Work No. 2.
   ===================================================================== *)

(* ---------- The message ---------- *)
(* Put message_Vxx.txt (produced by the Lab 2 program) next to the notebook. *)
SetDirectory[NotebookDirectory[]];
msgBytes = ReadByteArray["message_V1.txt"];               (* <-- your variant; exact bytes of the file *)
msg = ByteArrayToString[msgBytes, "UTF-8"];               (* the same message as text *)
StringTake[msg, 200]
Length[msgBytes]                                          (* size in bytes *)

(* ---------- Choosing the hash function ----------
   Task 2: i = (k mod 24) + 1 in list 1;  Task 3: i = (k mod 24) + 1 in list 2,
   k = your number in the group list.
   Names Wolfram understands: "MD2", "MD4", "MD5", "SHA", (= SHA-1), "SHA224", "SHA256",
   "SHA384", "SHA512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "RIPEMD160".
   For MD6, RipeMD-128/256/320, Whirlpool, NTLM or Haval, compute the hash with
   hash_value.py (or an online calculator) and paste the hex string instead. *)
hashRSA = "SHA256";                                       (* <-- hash for Task 2 *)
hashElG = "SHA256";                                       (* <-- hash for Task 3 *)

hHexRSA = Hash[msgBytes, hashRSA, "HexString"]            (* or: hHexRSA = "....pasted hex...." *)
hRSA = FromDigits[hHexRSA, 16]                            (* decimal value of the hash *)

hHexElG = Hash[msgBytes, hashElG, "HexString"]
hElG = FromDigits[hHexElG, 16]


(* ======================= Task 2 - RSA signature ======================= *)

(* 1. Keys: two primes of ~1537 bits, so that n has at least 3072 bits *)
p = RandomPrime[{2^1536, 2^1537 - 1}]
q = RandomPrime[{2^1536, 2^1537 - 1}]
n = p*q
BitLength[n]                                              (* >= 3072 *)
phi = (p - 1)*(q - 1)
e = 65537;
GCD[e, phi]                                               (* must be 1 *)
d = PowerMod[e, -1, phi]                                  (* private exponent *)
(* public key (e, n), private key (d, n) *)

(* 2. Signing (sender, with the PRIVATE key): s = h^d mod n *)
hRSA < n
s = PowerMod[hRSA, d, n]

(* 3. Verification (receiver, with the PUBLIC key):
      recompute the hash of the received message and compare it with s^e mod n *)
hCheck = PowerMod[s, e, n]
hCheck == FromDigits[Hash[msgBytes, hashRSA, "HexString"], 16]   (* True -> signature valid *)

(* Demonstration: a modified message does not verify *)
fakeBytes = Join[msgBytes, ByteArray[{46}]];           (* message + "." *)
PowerMod[s, e, n] == FromDigits[Hash[fakeBytes, hashRSA, "HexString"], 16]   (* False *)


(* ======================= Task 3 - ElGamal signature ======================= *)

P = 32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928829023080573472625273554742461245741026202527916572972862706300325263428213145766931414223654220941111348629991657478268034230553086349050635557712219187890332729569696129743856241741236237225197346402691855797767976823014625397933058015226858730761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931873959143374175837826000278034973198552060607533234122603254684088120031105907484281003994966956119696956248629032338072839127039;
g = 2;
BitLength[P]

(* 1. Keys: private x in [2, P-2], public y = g^x mod P *)
x = RandomInteger[{2, P - 2}]
y = PowerMod[g, x, P]

(* 2. Signing: random k with 1 < k < P-1 and gcd(k, P-1) = 1 *)
k = RandomInteger[{2, P - 2}];
While[GCD[k, P - 1] != 1, k = RandomInteger[{2, P - 2}]];
k
GCD[k, P - 1]                                             (* 1 *)
r = PowerMod[g, k, P]
kInv = PowerMod[k, -1, P - 1]                             (* k^-1 mod (P-1) *)
s2 = Mod[(hElG - x*r)*kInv, P - 1]
(* signature = (r, s2) *)

(* 3. Verification: y^r * r^s2 mod P must equal g^h mod P *)
left = Mod[PowerMod[y, r, P]*PowerMod[r, s2, P], P]
right = PowerMod[g, hElG, P]
left == right                                             (* True -> signature valid *)
