"""Playfair cipher helpers for educational use."""

ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
MAX_DETAIL_PAIRS = 150


def _normalize_letters(value, name):
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    normalized = "".join(
        character for character in value.upper()
        if "A" <= character <= "Z"
    ).replace("J", "I")
    if not normalized:
        raise ValueError(f"{name} must contain at least one English letter")
    return normalized


def build_matrix(key):
    normalized_key = _normalize_letters(key, "key")
    ordered_letters = "".join(dict.fromkeys(normalized_key + ALPHABET))
    return [list(ordered_letters[index:index + 5]) for index in range(0, 25, 5)]


def _make_pairs(text):
    pairs = []
    index = 0
    while index < len(text):
        first = text[index]
        filler = "Q" if first == "X" else "X"
        if index + 1 == len(text) or text[index + 1] == first:
            pairs.append(first + filler)
            index += 1
        else:
            pairs.append(first + text[index + 1])
            index += 2
    return pairs


def playfair_process(text, key, action):
    if action not in {"encrypt", "decrypt"}:
        raise ValueError("action must be 'encrypt' or 'decrypt'")

    normalized_key = _normalize_letters(key, "key")
    normalized_text = _normalize_letters(text, "text")
    matrix = build_matrix(normalized_key)
    positions = {
        character: (row_index, column_index)
        for row_index, row in enumerate(matrix)
        for column_index, character in enumerate(row)
    }

    if action == "encrypt":
        pairs = _make_pairs(normalized_text)
    else:
        if len(normalized_text) % 2:
            raise ValueError("Playfair ciphertext must contain an even number of letters")
        pairs = [
            normalized_text[index:index + 2]
            for index in range(0, len(normalized_text), 2)
        ]

    direction = 1 if action == "encrypt" else -1
    result = []
    pair_steps = []
    for pair_index, pair in enumerate(pairs, start=1):
        first_row, first_column = positions[pair[0]]
        second_row, second_column = positions[pair[1]]
        if first_row == second_row:
            transformed = (
                matrix[first_row][(first_column + direction) % 5]
                + matrix[second_row][(second_column + direction) % 5]
            )
            rule = "same row: shift " + ("right" if direction > 0 else "left")
        elif first_column == second_column:
            transformed = (
                matrix[(first_row + direction) % 5][first_column]
                + matrix[(second_row + direction) % 5][second_column]
            )
            rule = "same column: shift " + ("down" if direction > 0 else "up")
        else:
            transformed = (
                matrix[first_row][second_column]
                + matrix[second_row][first_column]
            )
            rule = "rectangle: swap columns"
        result.append(transformed)
        if pair_index <= MAX_DETAIL_PAIRS:
            pair_steps.append(f"Pair {pair_index}: {pair} — {rule} → {transformed}")

    unique_key = "".join(dict.fromkeys(normalized_key))
    remaining_letters = "".join(
        character for character in ALPHABET if character not in unique_key
    )
    operations = [
        f"Keyword normalized (J becomes I): {normalized_key}",
        f"Unique keyword letters: {unique_key}",
        f"Remaining alphabet (without J): {remaining_letters}",
        "Fill the 5×5 square with the keyword letters, then the remaining alphabet.",
        f"Input prepared for {action}: {normalized_text}",
    ]
    if action == "encrypt":
        shown_pairs = pairs[:MAX_DETAIL_PAIRS]
        operations.append(
            f"Digraphs (X/Q fillers added when needed): {' '.join(shown_pairs)}"
        )
        if len(pairs) > MAX_DETAIL_PAIRS:
            operations.append(
                f"Showing the first {MAX_DETAIL_PAIRS} digraphs; all pairs were processed."
            )
    operations.extend(pair_steps)
    if len(pairs) > MAX_DETAIL_PAIRS:
        operations.append(
            f"Showing the first {MAX_DETAIL_PAIRS} pair steps; all pairs were processed."
        )

    steps = {
        "title": f"Playfair {action} steps",
        "matrix": [" ".join(row) for row in matrix],
        "operations": operations,
        "note": (
            "Only English letters are used; spaces and punctuation are removed, and J "
            "is treated as I. Decryption keeps filler letters because they cannot always "
            "be distinguished from the original message."
        ) if action == "decrypt" else (
            "Only English letters are used; spaces and punctuation are removed, and J is "
            "treated as I."
        ),
    }
    return "".join(result), steps


def playfair_encrypt(text, key):
    return playfair_process(text, key, "encrypt")[0]


def playfair_decrypt(text, key):
    return playfair_process(text, key, "decrypt")[0]
