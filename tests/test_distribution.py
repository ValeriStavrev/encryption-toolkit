import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DistributionTests(unittest.TestCase):
    def test_application_icon_assets_present(self):
        self.assertTrue((ROOT / "assets" / "icon.png").is_file())
        self.assertTrue((ROOT / "assets" / "encryption-toolkit.ico").is_file())

    def test_windows_packaging_files_present(self):
        self.assertTrue((ROOT / "build.ps1").is_file())
        self.assertTrue((ROOT / ".github" / "workflows" / "windows.yml").is_file())


if __name__ == "__main__":
    unittest.main()
