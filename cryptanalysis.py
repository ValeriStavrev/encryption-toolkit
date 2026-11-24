"""Educational Caesar-cipher cryptanalysis using exhaustive search.

A Caesar cipher has only 25 non-identity shifts, so we try all of them.
The ranking is a *heuristic* for English text, not proof or probability.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from cipher import decrypt_text

# Expected relative frequencies of A-Z in English text (percent).
ENGLISH_FREQUENCIES = (
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966,
    0.153, 0.772, 4.025, 2.406, 6.749, 7.507, 1.929, 0.095, 5.987,
    6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074,
)

# Small built-in word list: useful for familiar phrases, but not comprehensive.
# This educational example does not use an online service or download a model.
COMMON_WORDS = frozenset(
    "a about after again all also am an and any are as at attack back be because "
    "been before best better big book both but by can come could day decryption "
    "did do does done down each end encryption even every file find first for from "
    "get give go good had has have he hello her here him his how i if in into is "
    "it its just key know like little long look made make many may me message more "
    "most my new no not now of on one only or original our out over password "
    "people quick read really right same say secret see she should small so some "
    "something start still take test text than that the their them then there "
    "these they thing this time to too try two up use very want was way we well "
    "were what when where which who why will with word world would you your "
    "brown fox jumps lazy dog dawn meet tomorrow tonight morning night safe "
    "secure data cipher cryptography computer python security simple hidden "
    "sample example learning project check correct result encrypt decrypt "
    "encrypted decrypted works working open close code shift three four five "
    "six seven eight nine ten one two yes thanks thank please friend"
    .split()
)

# Frequent English letter pairs and triples. The weights are a transparent,
# approximate scoring aid, NOT trained probabilities. Sequences are counted
# within words rather than crossing whitespace/punctuation boundaries.
COMMON_BIGRAMS = {
    "th": 3.0, "he": 2.8, "in": 2.5, "er": 2.5, "an": 2.4,
    "re": 2.3, "on": 2.2, "at": 2.1, "en": 2.1, "nd": 2.0,
    "ti": 2.0, "es": 1.9, "or": 1.9, "te": 1.9, "of": 1.8,
    "ed": 1.8, "is": 1.8, "it": 1.8, "al": 1.7, "ar": 1.7,
    "st": 1.7, "to": 1.7, "nt": 1.7, "ng": 1.6, "se": 1.6,
    "ha": 1.6, "as": 1.6, "ou": 1.5, "io": 1.5, "le": 1.5,
    "ve": 1.4, "co": 1.4, "me": 1.4, "de": 1.4, "hi": 1.4,
    "ri": 1.4, "ro": 1.4, "ic": 1.4, "ne": 1.4, "ea": 1.4,
}
COMMON_TRIGRAMS = {
    "the": 4.5, "and": 4.2, "ing": 4.1, "her": 3.5, "hat": 3.3,
    "his": 3.2, "tha": 3.2, "ere": 3.1, "for": 3.0, "ent": 3.0,
    "ion": 3.0, "ter": 2.9, "was": 2.9, "you": 2.9, "ith": 2.8,
    "ver": 2.8, "all": 2.8, "wit": 2.7, "thi": 2.7, "tio": 2.7,
    "ati": 2.7, "ers": 2.6, "rea": 2.6, "ear": 2.6, "est": 2.6,
    "not": 2.6, "out": 2.6, "one": 2.6, "our": 2.6, "int": 2.5,
    "con": 2.5, "res": 2.5, "eve": 2.4, "men": 2.4, "ght": 2.4,
    "ain": 2.4, "ted": 2.4, "ons": 2.3, "com": 2.3,
}


@dataclass(frozen=True)
class Candidate:
    """One possible decoding and its relative English-likeness score."""

    key: int
    plaintext: str
    score: float  # Larger = better English-language fit, NOT a probability.


def english_score(text: str) -> float:
    """Compute an English-likeness score (higher is better, not percent).

    Components: negative chi-squared letter-frequency divergence, recognized
    words, and approximate frequent English 2- and 3-letter patterns.
    Different text lengths should not be compared by raw score.
    """
    counts = [0] * 26
    letters = 0
    word_hits = 0
    bigram_weight = 0.0
    trigram_weight = 0.0

    for match in re.finditer(r"[A-Za-z]+", text):
        word = match.group().lower()
        letters += len(word)
        if word in COMMON_WORDS:
            word_hits += 1
        for char in word:
            counts[ord(char) - ord("a")] += 1
        for index in range(len(word) - 1):
            bigram_weight += COMMON_BIGRAMS.get(word[index:index + 2], 0.0)
        for index in range(len(word) - 2):
            trigram_weight += COMMON_TRIGRAMS.get(word[index:index + 3], 0.0)

    if letters == 0:
        return 0.0

    chi_square = sum(
        (count - letters * frequency / 100.0) ** 2 / (letters * frequency / 100.0)
        for count, frequency in zip(counts, ENGLISH_FREQUENCIES)
    )
    # These are heuristic POINTS. Their relative order is what matters.
    return float(-chi_square + 12.0 * word_hits + 1.3 * bigram_weight + 2.4 * trigram_weight)


def ranking_note(ciphertext: str) -> str:
    """Explain how much text is available for the heuristic ranking.

    These descriptive warnings deliberately avoid invented confidence scores.
    """
    letter_count = sum(char.isascii() and char.isalpha() for char in ciphertext)
    if letter_count < 12:
        return (
            f"Only {letter_count} English letters: very short messages are hard to rank. "
            "Check all 25 results."
        )
    if letter_count < 40:
        return (
            f"Only {letter_count} English letters: the ranking may be unreliable. "
            "Check several candidates."
        )
    return (
        f"Analyzed {letter_count:,} English letters. The top result is still "
        "a heuristic guess, not proof."
    )


def brute_force_caesar(
    ciphertext: str,
    progress: Callable[[int], None] | None = None,
) -> list[Candidate]:
    """Try each nonzero Caesar shift and rank all 25 plaintext candidates.

    The progress callback receives 1..25 after each completed shift.
    Does not read, modify or attempt to decrypt encrypted files.
    """
    if not isinstance(ciphertext, str):
        raise TypeError("Encrypted text must be a string.")
    if not ciphertext.strip():
        raise ValueError("Enter encrypted text before starting the attack.")
    if not any("A" <= c <= "Z" or "a" <= c <= "z" for c in ciphertext):
        raise ValueError("Enter text containing at least one A-Z letter.")

    possibilities = []
    for key in range(1, 26):
        plaintext = decrypt_text(ciphertext, key)
        possibilities.append(Candidate(key, plaintext, english_score(plaintext)))
        if progress is not None:
            progress(key)
    return sorted(possibilities, key=lambda item: (-item.score, item.key))
