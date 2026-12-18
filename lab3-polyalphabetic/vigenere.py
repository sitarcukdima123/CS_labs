"""
Laboratory Work No. 3, Task 3.2 - Vigenère cipher for Romanian (31 letters, codes 0..30)

    c_i = (m_i + k_i) mod 31        m_i = (c_i - k_i) mod 31
"""
from romanian import ALPHABET, CODE, N, ask_text, ask_operation


def vigenere(text, key, decrypt=False):
    rows = {"text": [], "key": [], "code_t": [], "code_k": [], "res": [], "out": []}
    for i, ch in enumerate(text):
        k_ch = key[i % len(key)]            # key repeated over the whole message
        m, k = CODE[ch], CODE[k_ch]
        r = (m - k) % N if decrypt else (m + k) % N
        rows["text"].append(ch); rows["key"].append(k_ch)
        rows["code_t"].append(m); rows["code_k"].append(k)
        rows["res"].append(r); rows["out"].append(ALPHABET[r])
    return "".join(rows["out"]), rows


def print_table(rows, decrypt):
    sign = "-" if decrypt else "+"
    labels = [("Text", "text"), ("Key", "key"), ("Text code", "code_t"),
              ("Key code", "code_k"), (f"(T{sign}K) mod 31", "res"), ("Result", "out")]
    for start in range(0, len(rows["text"]), 20):        # 20 columns per line
        for label, key in labels:
            cells = rows[key][start:start + 20]
            print(f"{label:<15}" + "".join(f"{str(c):>4}" for c in cells))
        print()


def main():
    print("=== Vigenère cipher - Romanian alphabet (n = 31) ===")
    print("Codes: " + " ".join(f"{c}={i}" for i, c in enumerate(ALPHABET)))
    while True:
        op = ask_operation()
        if op == "0":
            break
        key = ask_text("Key (at least 7 letters): ", min_len=7)
        text = ask_text("Message: " if op == "E" else "Ciphertext: ")
        print(f"\nPrepared text: {text}\nKey:           {key}\n")
        result, rows = vigenere(text, key, decrypt=(op == "D"))
        print_table(rows, op == "D")
        print(("Ciphertext: " if op == "E" else "Decrypted message: ") + result + "\n")


if __name__ == "__main__":
    main()
