"""
Laboratory Work No. 1 - Caesar Cipher (Romanian alphabet, n = 31)

Task 1.1: classic Caesar cipher       c = (x + k) mod n,  m = (y - k) mod n
Task 1.2: Caesar cipher with two keys (numeric shift k1 + keyword k2 that
          permutes the alphabet before the shift is applied)

Letters are encoded ONLY through the table below (A = 0 ... Z = 30);
no ASCII / Unicode code points are used to compute the shift.
"""

# Table 2 from the lab: Romanian alphabet, n = 31
ALPHABET = ["A", "Ă", "Â", "B", "C", "D", "E", "F", "G", "H", "I", "Î", "J", "K", "L",
            "M", "N", "O", "P", "Q", "R", "S", "Ș", "T", "Ț", "U", "V", "W", "X", "Y", "Z"]
N = len(ALPHABET)  # 31

# Letters that are typed differently on some keyboards (cedilla instead of comma below)
VARIANTS = {"Ş": "Ș", "ş": "Ș", "Ţ": "Ț", "ţ": "Ț"}

# Uppercase mapping done through an explicit table (lowercase -> uppercase)
LOWER = ["a", "ă", "â", "b", "c", "d", "e", "f", "g", "h", "i", "î", "j", "k", "l",
         "m", "n", "o", "p", "q", "r", "s", "ș", "t", "ț", "u", "v", "w", "x", "y", "z"]
TO_UPPER = {lo: up for lo, up in zip(LOWER, ALPHABET)}


def normalize(text):
    """Remove spaces, convert to uppercase and validate every character.
    Returns (clean_text, None) or (None, bad_character)."""
    result = []
    for ch in text:
        if ch == " ":
            continue                      # spaces are allowed and removed
        ch = VARIANTS.get(ch, ch)         # Ş -> Ș, Ţ -> Ț
        ch = TO_UPPER.get(ch, ch)         # lowercase -> uppercase
        if ch not in ALPHABET:
            return None, ch
        result.append(ch)
    return "".join(result), None


def build_permuted_alphabet(keyword):
    """Keyword letters first (each only once), then the remaining letters
    of the alphabet in their natural order."""
    permuted = []
    for ch in keyword + "".join(ALPHABET):
        if ch not in permuted:
            permuted.append(ch)
    return permuted


def caesar(text, k, alphabet, decrypt=False):
    """Shift every letter by k positions inside the given alphabet."""
    index = {letter: i for i, letter in enumerate(alphabet)}   # letter -> code
    shift = -k if decrypt else k
    out = []
    for ch in text:
        x = index[ch]
        y = (x + shift) % N             # Python's % is never negative, but we make it explicit
        if y < 0:
            y += N
        out.append(alphabet[y])
    return "".join(out)


# ------------------------------------------------------------------ input helpers
def ask_operation():
    while True:
        op = input("Operation - [E]ncrypt or [D]ecrypt: ").strip().upper()
        if op in ("E", "D"):
            return op
        print("  Error: type E for encryption or D for decryption.")


def ask_key():
    while True:
        raw = input(f"Key k (integer from 1 to {N - 1}): ").strip()
        if raw.lstrip("-").isdigit():
            k = int(raw)
            if 1 <= k <= N - 1:
                return k
        print(f"  Error: the key must be an integer between 1 and {N - 1} inclusive.")


def ask_text(prompt):
    while True:
        text, bad = normalize(input(prompt))
        if bad is not None:
            print(f"  Error: character '{bad}' is not allowed. Use only letters of the Romanian "
                  f"alphabet (A-Z, a-z, Ă Â Î Ș Ț, ă â î ș ț) and spaces.")
        elif not text:
            print("  Error: the text must contain at least one letter.")
        else:
            return text


def ask_keyword():
    while True:
        kw, bad = normalize(input("Keyword k2 (Romanian letters, at least 7 characters): "))
        if bad is not None:
            print(f"  Error: character '{bad}' is not allowed in the keyword. "
                  f"Only Romanian letters (including Ă Â Î Ș Ț) are accepted.")
        elif len(kw) < 7:
            print(f"  Error: the keyword must have at least 7 letters (you entered {len(kw)}).")
        else:
            return kw


def print_alphabet(title, alphabet):
    print(f"\n{title}")
    print("  Code:   " + " ".join(f"{i:>2}" for i in range(N)))
    print("  Letter: " + " ".join(f"{c:>2}" for c in alphabet))


# ------------------------------------------------------------------ tasks
def task_1_1():
    print("\n=== Task 1.1: Caesar cipher (one key) ===")
    op = ask_operation()
    k = ask_key()
    text = ask_text("Message: " if op == "E" else "Ciphertext: ")
    print(f"\nPrepared text: {text}")
    result = caesar(text, k, ALPHABET, decrypt=(op == "D"))
    print(("Ciphertext: " if op == "E" else "Decrypted message: ") + result)


def task_1_2():
    print("\n=== Task 1.2: Caesar cipher with two keys ===")
    op = ask_operation()
    k1 = ask_key()
    k2 = ask_keyword()
    permuted = build_permuted_alphabet(k2)
    print_alphabet("Standard alphabet:", ALPHABET)
    print_alphabet(f"Alphabet permuted with keyword '{k2}':", permuted)
    text = ask_text("\nMessage: " if op == "E" else "\nCiphertext: ")
    print(f"\nPrepared text: {text}")
    result = caesar(text, k1, permuted, decrypt=(op == "D"))
    print(("Ciphertext: " if op == "E" else "Decrypted message: ") + result)


def main():
    while True:
        print("\n========== Caesar Cipher - Romanian alphabet (n = 31) ==========")
        print("1. Task 1.1 - Caesar cipher")
        print("2. Task 1.2 - Caesar cipher with permutation (two keys)")
        print("0. Exit")
        choice = input("Choose: ").strip()
        if choice == "1":
            task_1_1()
        elif choice == "2":
            task_1_2()
        elif choice == "0":
            break
        else:
            print("  Error: choose 1, 2 or 0.")


if __name__ == "__main__":
    main()
