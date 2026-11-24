"""Tests for Level 3's educational Caesar brute-force tool."""

import unittest

from cipher import encrypt_text
from cryptanalysis import Candidate, brute_force_caesar, english_score, ranking_note


class BruteForceTests(unittest.TestCase):
    def test_all_25_keys_are_present(self):
        candidates = brute_force_caesar("KHOOR ZRUOG")
        self.assertEqual(len(candidates), 25)
        self.assertEqual({candidate.key for candidate in candidates}, set(range(1, 26)))

    def test_every_candidate_matches_decrypt_shift(self):
        original = "HELLO World! 123\nSecond LINE"
        ciphertext = encrypt_text(original, 17)
        for candidate in brute_force_caesar(ciphertext):
            self.assertEqual(encrypt_text(candidate.plaintext, candidate.key), ciphertext)

    def test_hello_world_best_guess(self):
        candidates = brute_force_caesar("KHOOR ZRUOG")
        self.assertEqual((candidates[0].key, candidates[0].plaintext), (3, "HELLO WORLD"))

    def test_attack_at_dawn_best_guess(self):
        self.assertEqual(brute_force_caesar("DWWDFN DW GDZQ")[0].plaintext,
                         "ATTACK AT DAWN")

    def test_typical_english_sentence_best_guess(self):
        original = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
        ciphertext = encrypt_text(original, 11)
        self.assertEqual(brute_force_caesar(ciphertext)[0].plaintext, original)

    def test_output_is_sorted_by_score_descending(self):
        candidates = brute_force_caesar("KHOOR ZRUOG")
        self.assertEqual([c.score for c in candidates],
                         sorted([c.score for c in candidates], reverse=True))

    def test_punctuation_capitalization_and_unicode_are_preserved(self):
        original = "Hello, 世界! 42 😀\nNew Line."
        ciphertext = encrypt_text(original, 8)
        result = next(c for c in brute_force_caesar(ciphertext) if c.key == 8)
        self.assertEqual(result.plaintext, original)

    def test_progress_callback_runs_for_every_key(self):
        progress = []
        brute_force_caesar("KHOOR", progress=progress.append)
        self.assertEqual(progress, list(range(1, 26)))

    def test_invalid_and_empty_input_rejected(self):
        with self.assertRaises(TypeError):
            brute_force_caesar(None)
        with self.assertRaises(ValueError):
            brute_force_caesar("")
        with self.assertRaises(ValueError):
            brute_force_caesar("  \n ")
        with self.assertRaises(ValueError):
            brute_force_caesar("1234 !? 😀")

    def test_relative_score_is_a_number(self):
        self.assertIsInstance(english_score("HELLO WORLD"), float)
        self.assertEqual(english_score("!!!!"), 0.0)

    def test_input_is_not_changed(self):
        ciphertext = "YMNX NX F YJXY!"
        saved = ciphertext
        brute_force_caesar(ciphertext)
        self.assertEqual(ciphertext, saved)

    def test_letter_patterns_help_rank_unknown_words(self):
        # Same letters and identical letter-frequency penalty, neither word
        # appears in our mini vocabulary: n-grams break the tie.
        self.assertGreater(english_score("THERMAL"), english_score("MRALEHT"))

    def test_scores_are_relative_not_percentages(self):
        # Relative scores may be negative or exceed 100; not probabilities.
        self.assertGreater(english_score("THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG " * 3), 100)
        self.assertLess(english_score("QZXJQZXJQZXJ"), 0)

    def test_warning_for_very_short_messages(self):
        self.assertIn("very short", ranking_note("KHOOR ZRUOG"))
        self.assertIn("all 25", ranking_note("KHOOR ZRUOG"))

    def test_warning_for_short_but_not_tiny_messages(self):
        self.assertIn("ranking may be unreliable", ranking_note("THE QUICK BROWN FOX JUMPS"))

    def test_note_for_longer_messages(self):
        self.assertIn("heuristic guess", ranking_note("THE ENCRYPTED MESSAGE CONTAINS INFORMATION ABOUT SECURE COMMUNICATION"))

    def test_new_english_sentence_with_unfamiliar_words(self):
        original = "UNFAMILIAR TERMINOLOGY FOR SCIENTIFIC EXPLORATION"
        candidates = brute_force_caesar(encrypt_text(original, 12))
        self.assertEqual((candidates[0].key, candidates[0].plaintext), (12, original))

    def test_very_long_message_produces_complete_candidates(self):
        original = ("THIS IS A LONG MESSAGE. ") * 4_000
        ciphertext = encrypt_text(original, 9)
        candidates = brute_force_caesar(ciphertext)
        self.assertEqual(len(candidates), 25)
        self.assertEqual(next(c.plaintext for c in candidates if c.key == 9), original)
        self.assertTrue(all(len(c.plaintext) == len(original) for c in candidates))


if __name__ == "__main__":
    unittest.main()
