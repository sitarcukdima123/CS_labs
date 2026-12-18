"""
Laboratory Work No. 4 - Block ciphers. The DES algorithm.

One program that implements every element of DES required by tasks 2.1 - 2.11
(task number = n mod 11, where n is the student's number in the group list; 0 -> 2.11),
plus a full 16-round encryption of one block and the alternative one-round task.

For every task the tables used and all intermediate steps are printed.
Input data can be typed by the user or generated randomly.
"""
import random
from des_tables import IP, IP_INV, E, P, PC1, PC2, SHIFTS, S_BOXES

# ======================================================================= helpers
def permute(bits, table):
    """Output bit i = input bit table[i] (tables are 1-based)."""
    return "".join(bits[pos - 1] for pos in table)


def xor(a, b):
    return "".join("0" if x == y else "1" for x, y in zip(a, b))


def left_shift(bits, n):
    return bits[n:] + bits[:n]


def group(bits, size):
    return " ".join(bits[i:i + size] for i in range(0, len(bits), size))


def to_hex(bits):
    return format(int(bits, 2), f"0{len(bits) // 4}X")


def hex_to_bits(h, n_bits):
    return format(int(h, 16), f"0{n_bits}b")


def text_to_bits(text):
    """8 characters -> 64 bits, using the ASCII code of every character."""
    return "".join(format(ord(c), "08b") for c in text)


def show_table(name, table, cols):
    print(f"\n{name} ({len(table)} entries):")
    for i in range(0, len(table), cols):
        print("   " + " ".join(f"{x:>2}" for x in table[i:i + cols]))


def show_bits(name, bits, size=None):
    size = size or (6 if len(bits) == 48 else 7 if len(bits) in (56, 28) else 4 if len(bits) == 32 else 8)
    print(f"{name:<14}= {group(bits, size)}   ({len(bits)} bits, hex {to_hex(bits)})")


def show_ascii(text):
    print("\nASCII codes of the characters:")
    print("  Char  Dec  Hex  Binary")
    for c in text:
        print(f"   {c!r:<4} {ord(c):>3}  {ord(c):02X}   {ord(c):08b}")


def show_sbox(j):
    print(f"\nS{j}:      " + " ".join(f"{c:>2}" for c in range(16)))
    for r, row in enumerate(S_BOXES[j - 1]):
        print(f"  row {r}:  " + " ".join(f"{v:>2}" for v in row))


# ======================================================================= input
def ask_int(prompt, lo, hi):
    while True:
        raw = input(prompt).strip()
        if raw.isdigit() and lo <= int(raw) <= hi:
            return int(raw)
        print(f"  Error: enter an integer from {lo} to {hi}.")


def ask_text8(what):
    """8 printable ASCII characters, or random."""
    while True:
        raw = input(f"{what} - 8 characters (Enter = random): ")
        if raw == "":
            raw = "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
                          for _ in range(8))
            print(f"  generated: {raw}")
        if len(raw) == 8 and all(32 <= ord(c) <= 126 for c in raw):
            return raw
        print("  Error: exactly 8 printable ASCII characters are required.")


def ask_bits(what, n_bits):
    """n bits given in binary or hex, or random."""
    n_hex = n_bits // 4
    while True:
        raw = input(f"{what} - {n_bits} bits in binary or {n_hex} hex digits (Enter = random): ")
        raw = raw.replace(" ", "")
        if raw == "":
            bits = "".join(random.choice("01") for _ in range(n_bits))
            print(f"  generated: {group(bits, 4)}  (hex {to_hex(bits)})")
            return bits
        if len(raw) == n_bits and set(raw) <= {"0", "1"}:
            return raw
        if len(raw) == n_hex and all(c in "0123456789abcdefABCDEF" for c in raw):
            return hex_to_bits(raw, n_bits)
        print(f"  Error: enter exactly {n_bits} binary digits or {n_hex} hexadecimal digits.")


# ======================================================================= DES pieces
def make_k_plus(key_bits, verbose=True):
    k_plus = permute(key_bits, PC1)
    if verbose:
        show_table("PC-1", PC1, 7)
        print()
        show_bits("K (64)", key_bits, 8)
        show_bits("K+ = PC1(K)", k_plus, 7)
    return k_plus


def make_cd(k_plus, upto=16, verbose=True):
    c, d = k_plus[:28], k_plus[28:]
    cds = [(c, d)]
    if verbose:
        print("\nShifts per round: " + " ".join(map(str, SHIFTS)))
        print(f"\nC0 = {group(c, 7)}\nD0 = {group(d, 7)}")
    for i in range(1, upto + 1):
        c, d = left_shift(c, SHIFTS[i - 1]), left_shift(d, SHIFTS[i - 1])
        cds.append((c, d))
        if verbose:
            print(f"\nRound {i:>2}: shift left by {SHIFTS[i - 1]}")
            print(f"  C{i:<2} = {group(c, 7)}\n  D{i:<2} = {group(d, 7)}")
    return cds


def make_round_keys(k_plus, verbose=True, upto=16):
    cds = make_cd(k_plus, upto, verbose)
    if verbose:
        show_table("PC-2", PC2, 6)
        print()
    keys = []
    for i in range(1, upto + 1):
        k = permute(cds[i][0] + cds[i][1], PC2)
        keys.append(k)
        if verbose:
            print(f"K{i:<2} = PC2(C{i}D{i}) = {group(k, 6)}   (hex {to_hex(k)})")
    return keys


def initial_permutation(block, verbose=True):
    ip = permute(block, IP)
    if verbose:
        show_table("IP", IP, 8)
        print()
        show_bits("M", block, 8)
        show_bits("IP(M)", ip, 8)
        show_bits("L0", ip[:32], 4)
        show_bits("R0", ip[32:], 4)
    return ip[:32], ip[32:]


def expand_and_xor(r_prev, k, i="i", verbose=True):
    e = permute(r_prev, E)
    b = xor(e, k)
    if verbose:
        show_table("E (expansion)", E, 6)
        print()
        show_bits(f"R{i}-1", r_prev, 4)
        show_bits(f"E(R{i}-1)", e, 6)
        show_bits(f"K{i}", k, 6)
        show_bits("K xor E(R)", b, 6)
        print("\nB1..B8 = " + "  ".join(f"B{j + 1}={b[6 * j:6 * j + 6]}" for j in range(8)))
    return b


def sbox_one(j, bj, verbose=True):
    row = int(bj[0] + bj[5], 2)
    col = int(bj[1:5], 2)
    val = S_BOXES[j - 1][row][col]
    out = format(val, "04b")
    if verbose:
        print(f"  B{j} = {bj}: row = {bj[0]}{bj[5]}b = {row}, column = {bj[1:5]}b = {col:>2}"
              f"  ->  S{j}[{row}][{col:>2}] = {val:>2} = {out}")
    return out


def sboxes(b48, verbose=True, show_tables=True):
    if verbose and show_tables:
        for j in range(1, 9):
            show_sbox(j)
        print()
    out = "".join(sbox_one(j + 1, b48[6 * j:6 * j + 6], verbose) for j in range(8))
    if verbose:
        show_bits("\nS1(B1)..S8(B8)", out, 4)
    return out


def compute_r(l_prev, s_out, i="i", verbose=True):
    f = permute(s_out, P)
    r = xor(l_prev, f)
    if verbose:
        show_table("P", P, 4)
        print()
        show_bits("S-box output", s_out, 4)
        show_bits("f = P(S)", f, 4)
        show_bits(f"L{i}-1", l_prev, 4)
        show_bits(f"R{i} = L xor f", r, 4)
    return r


def final_permutation(l16, r16, verbose=True):
    pre = r16 + l16                  # the halves are swapped after round 16
    c = permute(pre, IP_INV)
    if verbose:
        show_table("IP^-1", IP_INV, 8)
        print()
        show_bits("L16", l16, 4)
        show_bits("R16", r16, 4)
        show_bits("R16L16", pre, 8)
        show_bits("C = IP^-1", c, 8)
        print(f"\nEncrypted block (hex): {to_hex(c)}")
    return c


def des_encrypt_block(block, key_bits, rounds=16, verbose=True):
    """Full DES (or a shortened version with fewer rounds)."""
    if verbose:
        print("\n----- 1. Key schedule -----")
    k_plus = make_k_plus(key_bits, verbose)
    keys = make_round_keys(k_plus, verbose, upto=rounds)
    if verbose:
        print("\n----- 2. Initial permutation -----")
    l, r = initial_permutation(block, verbose)
    for i in range(1, rounds + 1):
        if verbose:
            print(f"\n----- Round {i}: L{i} = R{i - 1},  R{i} = L{i - 1} xor f(R{i - 1}, K{i}) -----")
        b = expand_and_xor(r, keys[i - 1], i, verbose and i == 1)
        s = sboxes(b, verbose, show_tables=(i == 1))
        new_r = compute_r(l, s, i, verbose and i == 1)
        l, r = r, new_r
        if verbose:
            show_bits(f"L{i}", l, 4)
            show_bits(f"R{i}", r, 4)
    if verbose:
        print("\n----- Final permutation -----")
    return final_permutation(l, r, verbose)


# ======================================================================= tasks
def t2_1():
    print("Task 2.1: given the DES key (8 characters), determine K+.")
    key = ask_text8("Key")
    show_ascii(key)
    make_k_plus(text_to_bits(key))


def t2_2():
    print("Task 2.2: given K+, determine Ci and Di for a given i.")
    k_plus = ask_bits("K+", 56)
    i = ask_int("i (1-16): ", 1, 16)
    cds = make_cd(k_plus, i)
    c, d = cds[i]
    print(f"\nResult:\n  C{i} = {group(c, 7)}\n  D{i} = {group(d, 7)}")


def t2_3():
    print("Task 2.3: given K+, determine the round key Ki for a given i.")
    k_plus = ask_bits("K+", 56)
    i = ask_int("i (1-16): ", 1, 16)
    keys = make_round_keys(k_plus, upto=i)
    print(f"\nResult: K{i} = {group(keys[-1], 6)}  (hex {to_hex(keys[-1])})")


def t2_4():
    print("Task 2.4: given the message (8 characters), find L1.")
    msg = ask_text8("Message")
    show_ascii(msg)
    l0, r0 = initial_permutation(text_to_bits(msg))
    print("\nIn every round L(i) = R(i-1), therefore L1 = R0 (no key is needed).")
    show_bits("L1 = R0", r0, 4)


def t2_5():
    print("Task 2.5: given K+, determine all 16 round keys Ki.")
    k_plus = ask_bits("K+", 56)
    make_round_keys(k_plus)


def t2_6():
    print("Task 2.6: in round i, Ki and R(i-1) are known. Compute B1B2...B8 = Ki xor E(R(i-1)).")
    k = ask_bits("Ki", 48)
    r = ask_bits("R(i-1)", 32)
    expand_and_xor(r, k)


def t2_7():
    print("Task 2.7: given B1B2...B8 (48 bits), find S1(B1)S2(B2)...S8(B8).")
    b = ask_bits("B1..B8", 48)
    sboxes(b)


def t2_8():
    print("Task 2.8: compute Ri for round k, given L(k-1) and the result of the S-boxes.")
    l_prev = ask_bits("L(k-1)", 32)
    s = ask_bits("S1(B1)..S8(B8)", 32)
    compute_r(l_prev, s, "k")


def t2_9():
    print("Task 2.9: in round i we have Ki xor E(R(i-1)) (48 bits). Determine Sj(Bj) for a given j.")
    b = ask_bits("Ki xor E(R(i-1))", 48)
    j = ask_int("j (1-8): ", 1, 8)
    print("\nB1..B8 = " + "  ".join(f"B{x + 1}={b[6 * x:6 * x + 6]}" for x in range(8)))
    show_sbox(j)
    print()
    res = sbox_one(j, b[6 * (j - 1):6 * j])
    print(f"\nResult: S{j}(B{j}) = {res}  (= {int(res, 2)})")


def t2_10():
    print("Task 2.10: S1(B1)...S8(B8) and L(i-1) are known. Compute Ri.")
    s = ask_bits("S1(B1)..S8(B8)", 32)
    l_prev = ask_bits("L(i-1)", 32)
    compute_r(l_prev, s)


def t2_11():
    print("Task 2.11: after encrypting a block we obtained L16 and R16. "
          "Determine the encrypted block in hex.")
    l16 = ask_bits("L16", 32)
    r16 = ask_bits("R16", 32)
    final_permutation(l16, r16)


def full_des():
    print("Full DES encryption of one 64-bit block (16 rounds), with every step.")
    mode = input("Enter data as [T]ext (8 chars) or [H]ex (16 digits)? ").strip().upper()
    if mode == "T":
        msg, key = ask_text8("Message"), ask_text8("Key")
        block, key_bits = text_to_bits(msg), text_to_bits(key)
    else:
        block, key_bits = ask_bits("Message block", 64), ask_bits("Key", 64)
    des_encrypt_block(block, key_bits)


ALT_MESSAGE = ("The Data Encryption Standard (DES) specifies two FIPS approved cryptographic algorithms "
               "as required by FIPS 140-1. When used in conjunction with American National Standards "
               "Institute (ANSI) X9.52 standard, this publication provides a complete description of the "
               "mathematical algorithms for encrypting (enciphering) and decrypting (deciphering) binary "
               "coded information. Encrypting data converts it to an unintelligible form called cipher. "
               "Decrypting cipher converts the data back to its original form called plaintext. The "
               "algorithms described in this standard specifies both enciphering and deciphering "
               "operations which are based on a binary number called a key.")


def alternative_task():
    print("Alternative task: encrypt block i of message m with key k using a ONE-round DES")
    print("(the final permutation is applied right after round 1).")
    blocks = [ALT_MESSAGE[j:j + 8] for j in range(0, len(ALT_MESSAGE), 8)]
    blocks[-1] = blocks[-1].ljust(8)          # pad the last block with spaces
    i = ask_int(f"Block index i (1-{len(blocks)}): ", 1, len(blocks))
    print(f"Block {i}: {blocks[i - 1]!r}")
    key = ask_text8("Key k")
    show_ascii(blocks[i - 1])
    des_encrypt_block(text_to_bits(blocks[i - 1]), text_to_bits(key), rounds=1)


TASKS = {"1": t2_1, "2": t2_2, "3": t2_3, "4": t2_4, "5": t2_5, "6": t2_6,
         "7": t2_7, "8": t2_8, "9": t2_9, "10": t2_10, "11": t2_11,
         "12": full_des, "13": alternative_task}


def main():
    while True:
        print("\n================ DES - Laboratory Work No. 4 ================")
        print(" 1. Task 2.1  key (8 chars)          -> K+")
        print(" 2. Task 2.2  K+, i                  -> Ci, Di")
        print(" 3. Task 2.3  K+, i                  -> Ki")
        print(" 4. Task 2.4  message (8 chars)      -> L1")
        print(" 5. Task 2.5  K+                     -> K1..K16")
        print(" 6. Task 2.6  Ki, R(i-1)             -> B1..B8")
        print(" 7. Task 2.7  B1..B8                 -> S1(B1)..S8(B8)")
        print(" 8. Task 2.8  L(k-1), S-box output   -> Rk")
        print(" 9. Task 2.9  Ki xor E(R(i-1)), j    -> Sj(Bj)")
        print("10. Task 2.10 S-box output, L(i-1)   -> Ri")
        print("11. Task 2.11 L16, R16               -> encrypted block (hex)")
        print("12. Full DES of one block (16 rounds, all steps)")
        print("13. Alternative task: one-round DES of block i of the given message")
        print(" 0. Exit")
        choice = input("Choose (your task = n mod 11, 0 -> 11): ").strip()
        if choice == "0":
            break
        if choice in TASKS:
            print()
            TASKS[choice]()
        else:
            print("  Error: choose a number from 0 to 13.")


if __name__ == "__main__":
    main()
