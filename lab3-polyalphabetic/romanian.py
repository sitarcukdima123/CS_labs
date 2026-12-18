"""Shared helpers: Romanian alphabet (31 letters) and input validation."""

ALPHABET = ["A", "Ă", "Â", "B", "C", "D", "E", "F", "G", "H", "I", "Î", "J", "K", "L",
            "M", "N", "O", "P", "Q", "R", "S", "Ș", "T", "Ț", "U", "V", "W", "X", "Y", "Z"]
LOWER = ["a", "ă", "â", "b", "c", "d", "e", "f", "g", "h", "i", "î", "j", "k", "l",
         "m", "n", "o", "p", "q", "r", "s", "ș", "t", "ț", "u", "v", "w", "x", "y", "z"]
N = len(ALPHABET)                       # 31
CODE = {letter: i for i, letter in enumerate(ALPHABET)}   # A=0 ... Z=30
TO_UPPER = dict(zip(LOWER, ALPHABET))
VARIANTS = {"Ş": "Ș", "ş": "Ș", "Ţ": "Ț", "ţ": "Ț"}       # cedilla -> comma below

ALLOWED_MSG = ("Allowed characters: 'A'-'Z', 'a'-'z' and the Romanian letters "
               "Ă Â Î Ș Ț / ă â î ș ț (spaces are removed).")


def normalize(text):
    """Remove spaces, uppercase, validate. Returns (text, None) or (None, bad_char)."""
    out = []
    for ch in text:
        if ch == " ":
            continue
        ch = VARIANTS.get(ch, ch)
        ch = TO_UPPER.get(ch, ch)
        if ch not in CODE:
            return None, ch
        out.append(ch)
    return "".join(out), None


def ask_text(prompt, min_len=1):
    while True:
        text, bad = normalize(input(prompt))
        if bad is not None:
            print(f"  Error: character '{bad}' is not allowed. {ALLOWED_MSG}")
        elif len(text) < min_len:
            print(f"  Error: at least {min_len} letters are required (you entered {len(text)}).")
        else:
            return text


def ask_operation():
    while True:
        op = input("Operation - [E]ncrypt or [D]ecrypt (0 = exit): ").strip().upper()
        if op in ("E", "D", "0"):
            return op
        print("  Error: type E, D or 0.")
