# Cryptography and Security - Laboratory Works

All programs are written in Python 3 (no external packages needed). Labs 5 and 6 use Wolfram Mathematica / wolframalpha.com, as required by the tasks. Lab 5 option 2 uses OpenSSL with Bash.

| Lab | Folder | Run |
|---|---|---|
| 1. Caesar cipher (Romanian, n = 31) | `lab1-caesar` | `python caesar.py` |
| 2. Frequency analysis of a monoalphabetic cipher | `lab2-frequency-analysis` | `python frequency_attack.py <variant>` |
| 3. Polyalphabetic ciphers: Playfair (odd n) / Vigenère (even n) | `lab3-polyalphabetic` | `python playfair.py` or `python vigenere.py` |
| 4. DES, tasks 2.1–2.11 (task = n mod 11) | `lab4-des` | `python des_lab.py` |
| 5. RSA, ElGamal, Diffie–Hellman (Wolfram) | `lab5-public-key` | open `lab5_rsa_elgamal_dh.wl` in Mathematica |
| 5. Option 2: PKI with OpenSSL | `lab5-pki-openssl` | `bash pki.sh` |
| 6. Hash functions and digital signatures (Wolfram) | `lab6-hash-signatures` | `lab6_signatures.wl` + `python hash_value.py` |

## Lab 1 - Caesar cipher
* Letters are encoded only through Table 2 (A = 0, Ă = 1, …, Z = 30); no ASCII/Unicode arithmetic.
* Key 1..30, text containing only Romanian letters; spaces are removed and the text is uppercased. Ş/Ţ written with a cedilla are accepted as Ș/Ț.
* Task 1.2: a keyword of at least 7 letters builds the permuted alphabet: first the keyword letters, each used once, then the remaining letters in order. The program prints the permuted alphabet, and the same shift formula is applied to it.
* Key space: 30 keys for 1.1; 30 · 31! key pairs for 1.2, though no more than 31! of them give different substitutions. Neither version resists frequency analysis.

## Lab 2 - Frequency analysis
`python frequency_attack.py 5` takes variant 5 and prints the letter-frequency tables (2.3 and 2.4), then performs the substitutions step by step. As in the example in section 2.3, letters still encrypted are shown in UPPERCASE and recovered letters in lowercase. It then prints the recovered key (Table 2.5) and the full plaintext. The plaintext is also saved to `message_V5.txt`, which Lab 6 needs. The ciphertexts of all 23 variants are in `variants.json`.

## Lab 3 - Polyalphabetic ciphers
* **Vigenère**: `c = (m + k) mod 31` and `m = (c − k) mod 31` over the 31-letter alphabet. The program prints a table with every letter and its code.
* **Playfair**: 31 letters do not fit a square. As in the classic cipher, where I and J share a cell, J is merged with I, which leaves 30 letters in a 5 × 6 matrix. A filler X separates doubled letters (Q when the letter itself is X), and X also pads an odd length. The row, column and rectangle rules are printed for every pair. Removing the fillers and restoring the spaces is done by hand, as the task requires.

## Lab 4 - DES
One menu covers all of tasks 2.1–2.11. Your task is `n mod 11`, where 0 means 2.11. Item 12 runs a full 16-round encryption with every step printed, and item 13 is the alternative task: a one-round DES of block *i* of the given text. Every input can be typed in binary or hex, or generated at random by pressing Enter. The implementation reproduces the classic test vector `K = 133457799BBCDFF1`, `M = 0123456789ABCDEF` → `85E813540F0AB405`.

## Lab 5 - Public-key cryptography (Wolfram)
`lab5_rsa_elgamal_dh.wl` holds the Wolfram code for:
* **RSA** with n ≥ 2048 bits;
* **ElGamal** with the given 2048-bit p and g = 2;
* **Diffie–Hellman** between Alisa and Bob, where the AES-256 key is the SHA-256 hash of the shared secret.

Before running it, set `msg = "Nume Prenume"` to your own name. The message is converted to ASCII, then to hex, then to decimal, as the note in the task requires.

## Lab 5 (option 2) - PKI with OpenSSL
```
bash pki.sh init-ca              # root key RSA 4096, self-signed certificate valid 3650 days
bash pki.sh issue alice          # RSA 2048 key, certificate signed by the CA, valid 365 days
bash pki.sh sign alice doc.txt   # doc.txt.alice.sig
bash pki.sh verify alice doc.txt # checks the certificate (CA + CRL), then the signature
bash pki.sh revoke alice         # revocation + new CRL -> later verification is rejected
bash pki.sh list
```

## Lab 6 - Hash functions and digital signatures (Wolfram)
1. Copy `message_V<variant>.txt` from Lab 2 next to `lab6_signatures.wl`.
2. Find the hash functions: `python hash_value.py message_V<variant>.txt <k>`. This prints i = (k mod 24) + 1 for both lists, along with the hash in hex and decimal.
3. In the notebook, set `hashRSA` and `hashElG`. For hash functions that Wolfram does not have (MD6, RipeMD-128/256/320, Whirlpool, Haval), paste the hex value instead.
4. Run the RSA signature (n ≥ 3072 bits) and the ElGamal signature (given p, g = 2). Both are checked on the original message, and the RSA signature is also checked on a modified one.
