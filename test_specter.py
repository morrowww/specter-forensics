import unittest

from specter import build_synthetic_sample, identify_format, triage_bytes


class TestSpecterForensics(unittest.TestCase):
    def test_synthetic_macho_triage(self):
        blob = build_synthetic_sample()
        self.assertIn("Mach-O", identify_format(blob))
        rep = triage_bytes(blob, "sample.bin")
        self.assertGreater(rep.overall_entropy, 6.0)
        self.assertIn("NETWORK_ENDPOINT", rep.indicator_hits)
        self.assertIn("CRYPTO_REF", rep.indicator_hits)

    def test_elf_detection(self):
        self.assertIn("ELF", identify_format(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64))


if __name__ == "__main__":
    unittest.main()
