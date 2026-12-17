import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from modules.block_cipher import (
    decrypt_nibbles,
    derive_key,
    encrypt_block,
    encrypt_nibbles,
)
from modules.crypto_utils import InvalidEncryptedFileError
from modules.decryption import decrypt_file
from modules.encryption import encrypt_file
from modules import history
from modules.text_codec import (
    ciphertext_to_blocks,
    container_to_base64,
    container_to_hex,
    text_to_container,
)


KEY = "1011"


class CyberVaultTests(unittest.TestCase):
    def test_pdf_ecb_example(self):
        plaintext = ["1010", "0010", "0011", "1010", "1001"]
        expected = ["0010", "0011", "0001", "0010", "0100"]
        self.assertEqual(encrypt_nibbles(plaintext, KEY, "ECB"), expected)

    def test_pdf_cbc_example_first_and_later_blocks(self):
        plaintext = ["1010", "0010", "0011", "1010", "1001"]
        cipher = encrypt_nibbles(plaintext, KEY, "CBC")
        self.assertEqual(cipher, ["0010", "0111", "1111", "1101", "1111"])

    def test_pdf_ctr_example(self):
        plaintext = ["1010", "0010"]
        cipher = encrypt_nibbles(plaintext, KEY, "CTR")
        self.assertEqual(cipher, ["1111", "0001"])

    def test_ecb_round_trip_and_decrypt_is_inverse(self):
        plaintext = ["1010", "0010", "0011", "1010", "1001"]
        cipher = encrypt_nibbles(plaintext, KEY, "ECB")
        self.assertEqual(decrypt_nibbles(cipher, KEY, "ECB"), plaintext)

    def test_cbc_round_trip(self):
        plaintext = ["1010", "0010", "0011", "1010", "1001"]
        cipher = encrypt_nibbles(plaintext, KEY, "CBC")
        self.assertEqual(decrypt_nibbles(cipher, KEY, "CBC"), plaintext)

    def test_ctr_round_trip(self):
        plaintext = ["1010", "0010"]
        cipher = encrypt_nibbles(plaintext, KEY, "CTR")
        self.assertEqual(decrypt_nibbles(cipher, KEY, "CTR"), plaintext)

    def test_encrypt_block_matches_material_formula(self):
        self.assertEqual(encrypt_block("1010", KEY), "0010")

    def test_round_trip_file_in_all_modes(self):
        original = "Materi Block Cipher 1011\n".encode("utf-8")
        for mode in ("ECB", "CBC", "CTR"):
            with self.subTest(mode=mode):
                encrypted, selected_mode = encrypt_file(
                    original,
                    "contoh.txt",
                    KEY,
                    mode,
                )
                plaintext, filename = decrypt_file(encrypted, KEY)
                self.assertEqual(selected_mode, mode)
                self.assertEqual(plaintext, original)
                self.assertEqual(filename, "contoh.txt")

    def test_empty_file_round_trip(self):
        encrypted, _ = encrypt_file(b"", "kosong.bin", KEY, "ECB")
        plaintext, filename = decrypt_file(encrypted, KEY)
        self.assertEqual(plaintext, b"")
        self.assertEqual(filename, "kosong.bin")

    def test_wrong_key_is_rejected_or_produces_no_plaintext(self):
        encrypted, _ = encrypt_file(b"konten rahasia", "rahasia.txt", KEY, "ECB")
        with self.assertRaises((InvalidEncryptedFileError, UnicodeDecodeError)):
            decrypt_file(encrypted, "0101")

    def test_empty_key_is_rejected(self):
        for bad_key in ("", "   ", "\t\n"):
            with self.subTest(key=bad_key):
                with self.assertRaises(ValueError):
                    encrypt_file(b"data", "data.txt", bad_key, "ECB")
                with self.assertRaises(ValueError):
                    decrypt_file(b"data", bad_key)

    def test_four_binary_characters_are_used_directly(self):
        self.assertEqual(derive_key("1011"), "1011")
        self.assertEqual(derive_key("  0110\n"), "0110")

    def test_text_keys_derive_a_valid_four_bit_key(self):
        for text_key in ("101", "10110", "10A1", "abcd", "rahasia-2026", "kunci rahasia 😀"):
            with self.subTest(key=text_key):
                derived = derive_key(text_key)
                self.assertEqual(len(derived), 4)
                self.assertTrue(set(derived) <= {"0", "1"})
                self.assertEqual(derived, derive_key(text_key))

    def test_round_trip_with_arbitrary_text_key_in_all_modes(self):
        original = "Isi file rahasia\n".encode("utf-8")
        for text_key in ("rahasia-2026", "P@ssw0rd!", "kata sandi panjang dengan spasi"):
            for mode in ("ECB", "CBC", "CTR"):
                with self.subTest(key=text_key, mode=mode):
                    encrypted, _ = encrypt_file(original, "catatan.txt", text_key, mode)
                    plaintext, filename = decrypt_file(encrypted, text_key)
                    self.assertEqual(plaintext, original)
                    self.assertEqual(filename, "catatan.txt")

    def test_different_text_key_with_different_derived_bits_is_rejected(self):
        right_key = "rahasia-2026"
        wrong_key = next(
            candidate
            for candidate in (f"salah-{index}" for index in range(100))
            if derive_key(candidate) != derive_key(right_key)
        )
        encrypted, _ = encrypt_file(b"konten rahasia", "rahasia.txt", right_key, "ECB")
        with self.assertRaises((InvalidEncryptedFileError, UnicodeDecodeError)):
            decrypt_file(encrypted, wrong_key)

    def test_encryption_and_decryption_forms_accept_key_with_surrounding_whitespace(self):
        app_path = Path(__file__).resolve().parents[1] / "app.py"
        with patch.object(history, "get_history", return_value=[]), patch.object(
            history,
            "record_activity",
        ):
            app = AppTest.from_file(str(app_path))
            app.session_state["current_page"] = "File Encryption"
            app.run()
            self.assertFalse(app.exception)

            app.file_uploader(key="encrypt_upload").upload(
                "sample.txt",
                b"sample contents",
            )
            app.text_input(key="encrypt_key").set_value(" 1011 ")
            app.form_submit_button[0].click().run()
            encrypted_data = app.session_state["encrypted_download"]
            self.assertTrue(encrypted_data)
            self.assertFalse(app.exception)

            app.radio(key="current_page").set_value("File Decryption").run()
            app.file_uploader(key="decrypt_upload").upload(
                "sample.txt-ECB.enc",
                encrypted_data,
            )
            app.text_input(key="decrypt_key").set_value("\t1011\n")
            app.form_submit_button[0].click().run()

        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["decrypted_download"], b"sample contents")
        self.assertEqual(app.session_state["decrypted_download_name"], "sample.txt")

    def test_text_codec_round_trip_base64_and_hex(self):
        encrypted, _ = encrypt_file("Halo dunia 🔐".encode("utf-8"), "pesan.txt", "rahasia", "CBC")
        for to_text in (container_to_base64, container_to_hex):
            with self.subTest(format=to_text.__name__):
                text = to_text(encrypted)
                self.assertEqual(text_to_container(text), encrypted)
                # pasted text may have extra spaces, tabs, and blank lines
                messy = "  \n" + text.replace("\n", " \t\n\n") + "  "
                self.assertEqual(text_to_container(messy), encrypted)
                plaintext, filename = decrypt_file(text_to_container(text), "rahasia")
                self.assertEqual(plaintext.decode("utf-8"), "Halo dunia 🔐")
                self.assertEqual(filename, "pesan.txt")

    def test_text_codec_rejects_garbage(self):
        encrypted, _ = encrypt_file(b"data", "data.txt", "rahasia", "ECB")
        for bad_text in ("", "   ", "bukan teks terenkripsi", "abcd", "zzzz1234",
                         container_to_base64(encrypted)[:-12]):
            with self.subTest(text=bad_text[:20]):
                with self.assertRaises(ValueError):
                    decrypt_file(text_to_container(bad_text), "rahasia")

    def test_ciphertext_blocks_view_matches_cipher_output(self):
        encrypted, _ = encrypt_file(b"A", "a.txt", KEY, "ECB")
        blocks = ciphertext_to_blocks(encrypted).split()
        self.assertTrue(blocks)
        self.assertTrue(all(len(block) == 4 and set(block) <= {"0", "1"} for block in blocks))
        self.assertEqual(
            decrypt_nibbles(blocks, KEY, "ECB")[:2],
            ["0000", "0000"],  # first payload byte is the high byte of the name length
        )

    def test_text_can_be_encrypted_and_decrypted_through_the_forms(self):
        app_path = Path(__file__).resolve().parents[1] / "app.py"
        with patch.object(history, "get_history", return_value=[]), patch.object(
            history,
            "record_activity",
        ):
            app = AppTest.from_file(str(app_path))
            app.session_state["current_page"] = "File Encryption"
            app.run()
            app.radio(key="encrypt_source").set_value("Teks").run()
            self.assertFalse(app.exception)

            app.text_area(key="encrypt_text").set_value("halo dunia")
            app.text_input(key="encrypt_key").set_value("kunci bebas!")
            app.form_submit_button[0].click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.session_state["encryption_error"], "")
            encrypted_data = app.session_state["encrypted_download"]
            self.assertTrue(encrypted_data)
            self.assertEqual(app.session_state["encrypted_download_name"], "pesan.txt-ECB.enc")

            app.radio(key="current_page").set_value("File Decryption").run()
            app.radio(key="decrypt_source").set_value("Teks").run()
            app.text_area(key="decrypt_text").set_value(container_to_base64(encrypted_data))
            app.text_input(key="decrypt_key").set_value("kunci bebas!")
            app.form_submit_button[0].click().run()

        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["decryption_error"], "")
        self.assertEqual(app.session_state["decrypted_download"], b"halo dunia")

    def test_empty_text_input_is_rejected_by_the_form(self):
        app_path = Path(__file__).resolve().parents[1] / "app.py"
        with patch.object(history, "get_history", return_value=[]), patch.object(
            history,
            "record_activity",
        ):
            app = AppTest.from_file(str(app_path))
            app.session_state["current_page"] = "File Encryption"
            app.run()
            app.radio(key="encrypt_source").set_value("Teks").run()
            app.text_input(key="encrypt_key").set_value("kunci bebas!")
            app.form_submit_button[0].click().run()
        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["encryption_error"], "Ketik teks yang akan dienkripsi.")
        self.assertFalse(app.session_state["encrypted_download"])

    def test_invalid_container_is_rejected(self):
        with self.assertRaises(InvalidEncryptedFileError):
            decrypt_file(b"bukan vault", KEY)

    def test_activity_history_persists_without_secrets_and_can_be_cleared(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            data_directory = Path(temporary_directory)
            history_file = data_directory / "history.json"
            with patch.object(history, "DATA_DIRECTORY", data_directory), patch.object(
                history,
                "HISTORY_FILE",
                history_file,
            ):
                history.record_activity("notes.txt", "Enkripsi", "Berhasil")
                records = history.get_history()
                self.assertEqual(records[0]["nama_file"], "notes.txt")
                self.assertEqual(records[0]["status"], "Berhasil")
                self.assertNotIn("1011", str(records))
                history.clear_history()
                self.assertEqual(history.get_history(), [])


if __name__ == "__main__":
    unittest.main()