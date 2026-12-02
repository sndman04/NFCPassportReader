import base64
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "extract.py"
CA_EXTENSIONS = ["-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]
spec = importlib.util.spec_from_file_location("master_list_extractor", SCRIPT)
extractor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extractor)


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
                               "-subj", "/CN=Synthetic-Extractor-Test", "-days", "1", *CA_EXTENSIONS], cls.key)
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

    def test_import_limits_preserve_previous_bundle(self):
        ldif = b"pkdMasterListContent:: " + base64.b64encode(self.signed) + b"\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "masterList.pem"
            for name, data, limit, maximum in (
                    ("country.ml", self.signed, "MAX_MASTER_LIST_BYTES", len(self.signed) - 1),
                    ("input.ldif", ldif, "MAX_MASTER_LIST_BYTES", len(self.signed) - 1),
                    ("input.ldif", ldif, "MAX_LDIF_LINE_BYTES", len(ldif) - 2),
                    ("input.ldif", ldif, "MAX_LDIF_BYTES", len(ldif) - 1),
                    ("input.ldif", ldif * 2, "MAX_LISTS", 1),
                    ("country.ml", self.signed, "MAX_CERTIFICATE_BYTES", len(self.certificate) - 1),
                    ("country.ml", self.signed, "MAX_DISTINCT_CERTIFICATES", 0),
                    ("country.ml", self.signed, "MAX_BUNDLE_BYTES", len(self.pem) - 1)):
                with self.subTest(limit=limit, name=name), mock.patch.object(extractor, limit, maximum):
                    source = root / name
                    source.write_bytes(data)
                    bundle.write_bytes(b"previous bundle")
                    with self.assertRaises(extractor.ExtractionError):
                        extractor.extract(source, bundle)
                    self.assertEqual(bundle.read_bytes(), b"previous bundle")
                    self.assertEqual(set(root.iterdir()), {source, bundle})
                    source.unlink()

    def test_folded_line_limit_counts_content_and_accepts_exact_boundary(self):
        with mock.patch.object(extractor, "MAX_LDIF_LINE_BYTES", 4):
            for text in (b"abcd\r\n", b"ab\r\n cd\r\n", b"ab\n \n cd"):
                self.assertEqual(list(extractor.unfolded_lines(io.BytesIO(text))), [b"abcd"])
            with self.assertRaises(extractor.ExtractionError):
                list(extractor.unfolded_lines(io.BytesIO(b"ab\n cde")))

    def test_duplicate_certificates_still_verify_each_list(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input.ldif"
            source.write_bytes((b"pkdMasterListContent:: " + base64.b64encode(self.signed) + b"\n") * 2)
            with mock.patch.object(extractor, "openssl", wraps=extractor.openssl) as calls, mock.patch.multiple(
                    extractor, MAX_LDIF_BYTES=source.stat().st_size, MAX_MASTER_LIST_BYTES=len(self.signed),
                    MAX_CERTIFICATE_BYTES=len(self.certificate), MAX_LISTS=2, MAX_DISTINCT_CERTIFICATES=1,
                    MAX_BUNDLE_BYTES=len(self.pem)):
                self.assertEqual(extractor.extract(source, root / "masterList.pem"), 1)
                self.assertEqual([call.args[0][0] for call in calls.call_args_list], ["cms", "x509", "cms"])

    def test_openssl_timeout_preserves_previous_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input.ml"
            source.write_bytes(self.signed)
            bundle = root / "masterList.pem"
            bundle.write_bytes(b"old")
            timeout = subprocess.TimeoutExpired("openssl", extractor.OPENSSL_TIMEOUT_SECONDS)
            with mock.patch.object(extractor.subprocess, "run", side_effect=timeout) as run:
                with self.assertRaisesRegex(extractor.ExtractionError, "^OpenSSL exceeded the processing time limit[.]$"):
                    extractor.extract(source, bundle)
                self.assertEqual(run.call_args.kwargs["timeout"], extractor.OPENSSL_TIMEOUT_SECONDS)
            self.assertEqual(bundle.read_bytes(), b"old")
            self.assertEqual(set(root.iterdir()), {source, bundle})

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
                                  "-subj", "/CN=Synthetic-Second-Root", "-days", "1", *CA_EXTENSIONS], self.key)
        other_der = self.openssl(["x509", "-outform", "DER"], other_pem)
        entries = sorted([(self.certificate, self.pem), (other_der, other_pem)])
        content = der(0x30, der(0x02, b"\0") + der(0x31, b"".join(item[0] for item in entries)))
        self.run_cli("multiple.ml", self.sign(content), True, b"".join(item[1] for item in entries))

    def test_signed_list_rejects_certificates_without_ca_authority(self):
        for constraints, usage in ((None, "keyCertSign"), ("CA:FALSE", "digitalSignature"), ("CA:FALSE", "keyCertSign"),
                                   ("CA:TRUE", "digitalSignature"), ("CA:TRUE", None)):
            with self.subTest(constraints=constraints, usage=usage):
                extensions = []
                if constraints:
                    extensions.extend(["-addext", "basicConstraints=critical," + constraints])
                if usage:
                    extensions.extend(["-addext", "keyUsage=critical," + usage])
                certificate = self.openssl(["req", "-new", "-x509", "-key", "/dev/stdin", "-config", "/dev/null",
                                            "-subj", "/CN=Synthetic-Entry", "-days", "1", "-outform", "DER",
                                            *extensions], self.key)
                content = der(0x30, der(0x02, b"\0") + der(0x31, b"".join(sorted([self.certificate, certificate]))))
                self.run_cli("wrong-role.ml", self.sign(content), False)

    def test_signed_list_accepts_link_ca_with_path_length(self):
        link_key = self.openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
        request = self.openssl(["req", "-new", "-key", "/dev/stdin", "-subj", "/CN=Synthetic-Link"], link_key)
        (self.root / "link.csr").write_bytes(request)
        (self.root / "link.ext").write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                                           "keyUsage=critical,keyCertSign,cRLSign\n")
        link = self.openssl(["x509", "-req", "-in", "link.csr", "-CA", "signer.pem", "-CAkey", "/dev/stdin",
                             "-set_serial", "2", "-days", "1", "-extfile", "link.ext"], self.key)
        entry = self.openssl(["x509", "-outform", "DER"], link)
        self.run_cli("link.ml", self.sign(der(0x30, der(0x02, b"\0") + der(0x31, entry))), True, link)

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
