"""
Laboratory Work No. 3, Task 3.1 - Playfair cipher for Romanian (31 letters)

The Romanian alphabet has 31 letters. As in the classic Playfair (where I and J
share one cell), J is merged with I, which leaves 30 letters -> a 5 x 6 matrix.

Rules:
  * text: uppercase, no spaces, J -> I, split into pairs;
    a pair of identical letters gets an 'X' inserted between them ('Q' if the letter is X);
    an odd length gets a final 'X' ('Q' if the last letter is X)
  * same row     -> each letter is replaced by the one to its right (left when decrypting)
  * same column  -> each letter is replaced by the one below it (above when decrypting)
  * rectangle    -> each letter is replaced by the letter in its own row and the other letter's column
The final step (removing fillers and restoring spaces) is done manually, as the task says.
"""
from romanian import ALPHABET, ask_text, ask_operation

ROWS, COLS = 5, 6
MATRIX_ALPHABET = [c for c in ALPHABET if c != "J"]      # 30 letters
assert len(MATRIX_ALPHABET) == ROWS * COLS


def merge_j(text):
    return text.replace("J", "I")


def build_matrix(key):
    letters = []
    for ch in merge_j(key) + "".join(MATRIX_ALPHABET):
        if ch not in letters:
            letters.append(ch)
    matrix = [letters[r * COLS:(r + 1) * COLS] for r in range(ROWS)]
    position = {ch: (r, c) for r, row in enumerate(matrix) for c, ch in enumerate(row)}
    return matrix, position


def print_matrix(matrix):
    print("\nPlayfair matrix (5 x 6, J = I):")
    print("    " + " ".join(f"{c:>2}" for c in range(COLS)))
    for r, row in enumerate(matrix):
        print(f"{r:>2}  " + " ".join(f"{ch:>2}" for ch in row))
    print()


def make_pairs(text):
    """Split prepared plaintext into digraphs, inserting fillers where needed."""
    text = merge_j(text)
    pairs, i = [], 0
    while i < len(text):
        a = text[i]
        b = text[i + 1] if i + 1 < len(text) else None
        filler = "Q" if a == "X" else "X"
        if b is None:                 # odd length
            pairs.append(a + filler); i += 1
        elif a == b:                  # double letter inside a pair
            pairs.append(a + filler); i += 1
        else:
            pairs.append(a + b); i += 2
    return pairs


def transform_pair(pair, position, matrix, decrypt):
    (r1, c1), (r2, c2) = position[pair[0]], position[pair[1]]
    d = -1 if decrypt else 1
    if r1 == r2:
        rule = "same row"
        return matrix[r1][(c1 + d) % COLS] + matrix[r2][(c2 + d) % COLS], rule
    if c1 == c2:
        rule = "same column"
        return matrix[(r1 + d) % ROWS][c1] + matrix[(r2 + d) % ROWS][c2], rule
    rule = "rectangle"
    return matrix[r1][c2] + matrix[r2][c1], rule


def playfair(text, key, decrypt=False, verbose=True):
    matrix, position = build_matrix(key)
    if verbose:
        print_matrix(matrix)
    if decrypt:
        text = merge_j(text)
        pairs = [text[i:i + 2] for i in range(0, len(text), 2)]
    else:
        pairs = make_pairs(text)
    out = []
    for p in pairs:
        res, rule = transform_pair(p, position, matrix, decrypt)
        if verbose:
            (r1, c1), (r2, c2) = position[p[0]], position[p[1]]
            print(f"  {p}  ({r1},{c1})({r2},{c2})  {rule:<11} -> {res}")
        out.append(res)
    return " ".join(pairs), "".join(out)


def main():
    print("=== Playfair cipher - Romanian alphabet ===")
    while True:
        op = ask_operation()
        if op == "0":
            break
        key = ask_text("Key (at least 7 letters): ", min_len=7)
        while True:
            text = ask_text("Message: " if op == "E" else "Ciphertext: ")
            if op == "D" and len(text) % 2:
                print("  Error: a Playfair ciphertext must have an even number of letters.")
                continue
            if op == "D" and any(text[i] == text[i + 1] for i in range(0, len(text), 2)):
                print("  Error: a Playfair ciphertext cannot contain a pair of identical letters.")
                continue
            break
        pairs, result = playfair(text, key, decrypt=(op == "D"))
        print(f"\nPairs:  {pairs}")
        if op == "E":
            print(f"Ciphertext: {result}\n")
        else:
            print(f"Decrypted message: {result}")
            print("(remove the filler letters X/Q and restore spaces manually; J appears as I)\n")


if __name__ == "__main__":
    main()
