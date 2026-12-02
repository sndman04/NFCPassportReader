import base64
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "extract.py"


def der(tag, value):
    size = len(value)
    length = size.to_bytes(max(1, (size.bit_length() + 7) // 8), "big")
    if size >= 128:
        length = bytes([128 + len(length)]) + length
    return bytes([tag]) + length + value


class MasterListExtractionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root = Path(cls.directory.name)
        # A disposable synthetic CMS signer. Private key stays in memory.
        cls.key = cls.openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
        cls.pem = cls.openssl(["req", "-new", "-x509", "-key", "/dev/stdin",
                               "-subj", "/CN=Synthetic-Extractor-Test", "-days", "1"], cls.key)
        (cls.root / "signer.pem").write_bytes(cls.pem)
        cls.certificate = cls.openssl(["x509", "-outform", "DER"], cls.pem)
        cls.content = der(0x30, der(0x02, b"\0") + der(0x31, cls.certificate))
        cls.signed = cls.sign(cls.content)

    @classmethod
    def openssl(cls, arguments, data=None):
        return subprocess.run(["openssl", *arguments], cwd=cls.root, input=data,
                              capture_output=True, check=True).stdout

    @classmethod
    def sign(cls, content, content_type="2.23.136.1.1.2", options=()):
        (cls.root / "content.der").write_bytes(content)
        return cls.openssl(["cms", "-sign", "-binary", "-nodetach", "-nosmimecap", "-econtent_type",
                            content_type, "-in", "content.der", "-signer", "signer.pem",
                            "-inkey", "/dev/stdin", "-outform", "DER", *options], cls.key)

    def run_cli(self, filename, content, succeeds, expected_pem=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "masterList.pem"
            original = b"previous bundle"
            output.write_bytes(original)
            (root / filename).write_bytes(content)
            result = subprocess.run([sys.executable, str(SCRIPT), filename], cwd=root, capture_output=True)
            self.assertEqual(result.returncode == 0, succeeds)
            expected = (expected_pem or self.pem) if succeeds else original
            self.assertTrue(output.read_bytes() == expected)
            self.assertEqual(set(os.listdir(root)), {filename, "masterList.pem"})
            self.assertNotIn(b"Synthetic-Extractor-Test", result.stdout + result.stderr)
            self.assertNotIn(b"BEGIN CERTIFICATE", result.stdout + result.stderr)

    def test_country_master_list(self):
        self.run_cli("country.ml", self.signed, True)

    def test_folded_ldif_attribute_forms_and_duplicates(self):
        encoded = base64.b64encode(self.signed)
        folded = b"\r\n ".join(encoded[i:i + 71] for i in range(0, len(encoded), 71))
        for attribute in (b"pkdMasterListContent", b"PKDMasterListContent;binary"):
            with self.subTest(attribute=attribute):
                self.run_cli("list.ldif", b"cn: Synthetic-Extractor-Test\r\n" + attribute + b":: " + folded, True)
        self.run_cli("both.ldif", b"pkdMasterListContent:: " + encoded +
                     b"\n\npkdMasterListContent;binary:: " + folded, True)

    def test_ldif_folding_before_value_and_inside_attribute_name(self):
        encoded = base64.b64encode(self.signed)
        for prefix in (b"pkdMasterListCon\n tent:: ", b"pkdMasterListContent;bi\r\n nary:: ",
                       b"pkdMasterListContent:\n : ", b"pkdMasterListContent::\n  "):
            with self.subTest(prefix=prefix):
                self.run_cli("folded.ldif", prefix + encoded, True)

    def test_valid_signature_with_wrong_content_type_preserves_bundle(self):
        # Same signer and valid CSCA payload, declared as an LDS Security Object.
        wrong_type = self.sign(self.content, content_type="2.23.136.1.1.1")
        self.run_cli("wrong-type.ml", wrong_type, False)

    def test_wrong_cms_version_preserves_bundle(self):
        # The OpenSSL-generated DER starts SignedData with v3 and a digest SET.
        version = self.signed.index(b"\x02\x01\x03\x31")
        wrong_version = bytearray(self.signed)
        wrong_version[version + 2] = 1
        self.run_cli("version.ml", wrong_version, False)

    def test_signer_profiles(self):
        self.run_cli("key-id.ml", self.sign(self.content, options=["-keyid"]), True)
        self.run_cli("missing-attributes.ml", self.sign(self.content, options=["-noattr"]), False)

    def test_multiple_master_list_signers(self):
        second = self.openssl(["req", "-new", "-x509", "-key", "/dev/stdin",
                               "-subj", "/CN=Synthetic-Second-Signer", "-days", "1"], self.key)
        (self.root / "second.pem").write_bytes(second)
        (self.root / "signed.der").write_bytes(self.signed)
        signed_twice = self.openssl(["cms", "-resign", "-binary", "-nosmimecap", "-inform", "DER",
                                     "-in", "signed.der", "-signer", "second.pem", "-inkey", "/dev/stdin",
                                     "-outform", "DER"], self.key)
        self.run_cli("two-signers.ml", signed_twice, True)

    def test_multiple_certificates_in_signed_set(self):
        other_pem = self.openssl(["req", "-new", "-x509", "-key", "/dev/stdin",
                                  "-subj", "/CN=Synthetic-Second-Root", "-days", "1"], self.key)
        other_der = self.openssl(["x509", "-outform", "DER"], other_pem)
        entries = sorted([(self.certificate, self.pem), (other_der, other_pem)])
        content = der(0x30, der(0x02, b"\0") + der(0x31, b"".join(item[0] for item in entries)))
        self.run_cli("multiple.ml", self.sign(content), True, b"".join(item[1] for item in entries))

    def test_invalid_or_empty_late_entry_preserves_bundle(self):
        first = b"pkdMasterListContent:: " + base64.b64encode(self.signed) + b"\n\n"
        for value in (b":: ", b":: !!!", b": unencoded", b":: " + base64.b64encode(b"invalid CMS")):
            with self.subTest(value_type=value[:3]):
                self.run_cli("bad.ldif", first + b"pkdMasterListContent;binary" + value, False)
        self.run_cli("empty.ldif", b"version: 1\n", False)

    def test_publish_failure_cleans_staged_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / "masterList.pem"
            destination.mkdir()
            (root / "country.ml").write_bytes(self.signed)
            result = subprocess.run([sys.executable, str(SCRIPT), "country.ml"], cwd=root, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(destination.is_dir())
            self.assertEqual(set(os.listdir(root)), {"country.ml", "masterList.pem"})
            self.assertNotIn(b"Traceback", result.stderr)

    def test_corrupt_signature_and_invalid_signed_structure_preserve_bundle(self):
        corrupt = bytearray(self.signed)
        corrupt[-1] ^= 1
        self.run_cli("bad.ml", corrupt, False)
        for content in (self.content[:-1], self.content + b"\0",
                        der(0x30, der(0x02, b"\0") + der(0x31, b"")),
                        der(0x30, der(0x02, b"\0") + der(0x31, der(0x30, b"")))):
            self.run_cli("bad.ml", self.sign(content), False)


if __name__ == "__main__":
    unittest.main()
