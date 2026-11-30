import importlib
import unittest


class ApplicationImportTests(unittest.TestCase):
    def test_main_imports(self):
        application = importlib.import_module("main")
        self.assertTrue(callable(application.main))
        self.assertTrue(hasattr(application, "EncryptionApp"))


if __name__ == "__main__":
    unittest.main()
