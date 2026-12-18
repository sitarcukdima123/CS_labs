"""
Laboratory Work No. 2 - Cryptanalysis of monoalphabetic ciphers (frequency analysis)

Usage:  python frequency_attack.py <variant number 1..23>

The program
  1. counts the letter frequencies of the intercepted ciphertext (Table 2.3 / 2.4),
  2. compares them with the frequencies of English (Table 2.2),
  3. performs the substitutions step by step, in the same way as the example in
     section 2.3 of the lab (still-encrypted letters in UPPERCASE, recovered letters
     in lowercase), explaining each guess,
  4. prints the recovered key (Table 2.5) and the full decrypted text.

Only letters are encrypted; digits, punctuation and spaces are left as they are.
"""
import json
import os
import re
import sys
from collections import Counter

ENGLISH_FREQ = {"a": 8.17, "b": 1.49, "c": 2.78, "d": 4.25, "e": 12.7, "f": 2.23, "g": 2.01,
                "h": 6.09, "i": 6.97, "j": 0.15, "k": 0.77, "l": 4.03, "m": 2.41, "n": 6.75,
                "o": 7.51, "p": 1.93, "q": 0.09, "r": 5.99, "s": 6.33, "t": 9.06, "u": 2.76,
                "v": 0.98, "w": 2.36, "x": 0.15, "y": 1.97, "z": 0.07}

# The order in which the plaintext letters are recovered, with the reasoning used.
# Each step names English words that become visible in the partially decrypted text.
STEPS = [
    ("et",  "The two most frequent ciphertext letters are mapped to the two most frequent English "
            "letters, 'e' and 't'."),
    ("h",   "The three-letter pattern 't?e' is very frequent: the most common English word is 'the'."),
    ("a",   "A one-letter word that is not 'i' must be 'a'; 'a' is also the third most frequent letter."),
    ("nd",  "The frequent pattern 'a??' -> 'and'."),
    ("o",   "Two-letter words 't?' -> 'to'; 'o' is among the most frequent letters."),
    ("f",   "Two-letter word 'o?' after nouns -> 'of'."),
    ("i",   "Words like '?n' and '?t' -> 'in', 'it'."),
    ("s",   "Words '?ha?'/'i?' -> 'is', 'was', 'has'."),
    ("r",   "Partial words such as 'ye?ea?', 'the?e' -> 'years', 'there'."),
    ("w",   "'?as', '?ith', '?hich' -> 'was', 'with', 'which'."),
    ("c",   "'?ode', 'se?ret' -> 'code', 'secret'."),
    ("y",   "'b?', 'man?', '?ears' -> 'by', 'many', 'years'."),
    ("l",   "'a?so', 'a??', '?ike' -> 'also', 'all', 'like'."),
    ("p",   "'?ublic', 'cry?t' -> 'public', 'crypt'."),
    ("g",   "'-in?' endings -> '-ing'."),
    ("u",   "'b?t', '?nder' -> 'but', 'under'."),
    ("m",   "'fro?', '?ost' -> 'from', 'most'."),
    ("b",   "'?ut', '?een' -> 'but', 'been'."),
    ("v",   "'ha?e', 'e?en' -> 'have', 'even'."),
    ("k",   "'?now', 'boo?' -> 'know', 'book'."),
    ("x",   "'te?t', 'ne?t' -> 'text', 'next'."),
    ("j",   "'?ust' -> 'just'."),
    ("q",   "'?ueen', '?uite' -> 'queen', 'quite'."),
    ("z",   "The remaining rare letter (e.g. 'puz?le', '?ero') -> 'z'."),
]

# Key recovered by the attack: ciphertext letter -> plaintext letter
# (the same key is used in every variant)
KEY = dict(zip("tahovcjqxelszgnubipwdkryfm", "abcdefghijklmnopqrstuvwxyz"))
INV = {p: c for c, p in KEY.items()}


def letter_counts(text):
    return Counter(ch for ch in text.lower() if "a" <= ch <= "z")


def show(text, known, limit=None):
    """Recovered letters in lowercase, unknown ones as UPPERCASE ciphertext letters."""
    out = []
    for ch in text[:limit] if limit else text:
        lo = ch.lower()
        if "a" <= lo <= "z":
            out.append(known[lo] if lo in known else lo.upper())
        else:
            out.append(ch)
    return "".join(out)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "variants.json"), encoding="utf-8") as f:
        variants = json.load(f)
    v = sys.argv[1] if len(sys.argv) > 1 else input(f"Variant (1-{len(variants)}): ").strip()
    text = variants[v]
    preview = 450

    print(f"===== Variant V{v}: intercepted ciphertext =====\n{text[:preview]} ...\n")

    counts = letter_counts(text)
    total = sum(counts.values())
    print(f"Table 2.3 - letter frequencies in the ciphertext ({total} letters):")
    for ch in "abcdefghijklmnopqrstuvwxyz":
        print(f"  {ch.upper()}: {counts[ch]:>4}  {100 * counts[ch] / total:5.2f}%")

    ranked = sorted("abcdefghijklmnopqrstuvwxyz", key=lambda c: -counts[c])
    eng_ranked = sorted(ENGLISH_FREQ, key=lambda c: -ENGLISH_FREQ[c])
    print("\nTable 2.4 - ciphertext letters sorted by frequency, next to English:")
    print("  Rank  Cipher   %      English   %")
    for i, (c, e) in enumerate(zip(ranked, eng_ranked), 1):
        print(f"  {i:>3}    {c.upper()}   {100 * counts[c] / total:5.2f}      {e}    {ENGLISH_FREQ[e]:5.2f}")

    known = {}
    for step, (plain_letters, why) in enumerate(STEPS, 1):
        new = []
        for p in plain_letters:
            c = INV[p]
            known[c] = p
            rank = ranked.index(c) + 1
            new.append(f"{c.upper()} -> {p}  (cipher rank {rank}, {100 * counts[c] / total:.2f}%)")
        print(f"\n----- Step {step}: {why}")
        for line in new:
            print("   " + line)
        print(show(text, known, preview) + " ...")

    print("\nTable 2.5 - reconstructed alphabet (key):")
    print("  Plain:  " + " ".join("abcdefghijklmnopqrstuvwxyz"))
    print("  Cipher: " + " ".join(INV[p].upper() for p in "abcdefghijklmnopqrstuvwxyz"))

    plain = show(text, KEY)
    print("\n===== Decrypted message =====")
    print(plain)

    # Saved for Laboratory Work No. 6, where this message is signed
    out = os.path.join(here, f"message_V{v}.txt")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(plain)
    print(f"\n(saved to {out})")


if __name__ == "__main__":
    main()
