#!/usr/bin/env python3
"""Extract CSCA certificates from an independently authenticated master list."""
import base64
import binascii
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


MAX_MASTER_LIST_BYTES = 16 * 1024 * 1024
MAX_CERTIFICATE_BYTES = 1024 * 1024
MAX_LDIF_LINE_BYTES = 24 * 1024 * 1024
MAX_LDIF_BYTES = 512 * 1024 * 1024
MAX_LISTS = 2048
MAX_DISTINCT_CERTIFICATES = 16384
MAX_BUNDLE_BYTES = 32 * 1024 * 1024
OPENSSL_TIMEOUT_SECONDS = 30


class ExtractionError(ValueError):
    """A high-level diagnostic safe to display on the command line."""


def read_master_lists(path):
    if path.suffix.lower() == ".ml":
        with path.open("rb") as stream:
            content = stream.read(MAX_MASTER_LIST_BYTES + 1)
        if len(content) > MAX_MASTER_LIST_BYTES:
            raise ExtractionError("Master list exceeds the size limit.")
        yield content
        return
    if path.suffix.lower() != ".ldif":
        raise ExtractionError("Expected an LDIF or ML file.")

    with path.open("rb") as stream:
        for line in unfolded_lines(stream):
            attribute, separator, value = line.partition(b":")
            if attribute.lower() in (b"pkdmasterlistcontent", b"pkdmasterlistcontent;binary"):
                if separator != b":" or not value.startswith(b":"):
                    raise ExtractionError("Expected a base64 master-list attribute.")
                yield decode_content(value[1:].lstrip(b" "))


def unfolded_lines(stream):
    # RFC 2849 permits a fold anywhere in a nonempty line, including its name.
    logical = bytearray()
    total = 0
    while True:
        physical = stream.readline(MAX_LDIF_LINE_BYTES + 3)  # allow CRLF
        if not physical:
            break
        total += len(physical)
        if total > MAX_LDIF_BYTES:
            raise ExtractionError("LDIF exceeds the file size limit.")
        line = physical.rstrip(b"\r\n")
        if len(line) > MAX_LDIF_LINE_BYTES or len(physical) - len(line) > 2:
            raise ExtractionError("Invalid or oversized LDIF line.")
        if line.startswith(b" "):
            if not logical:
                raise ExtractionError("Invalid LDIF continuation.")
            if len(logical) + len(line) - 1 > MAX_LDIF_LINE_BYTES:
                raise ExtractionError("LDIF line exceeds the size limit.")
            logical.extend(line[1:])
        else:
            if logical:
                yield bytes(logical)
            logical = bytearray(line)
    if logical:
        yield bytes(logical)


def decode_content(encoded):
    try:
        content = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        raise ExtractionError("Invalid base64 master-list content.") from None
    if not content:
        raise ExtractionError("Empty master-list attribute.")
    if len(content) > MAX_MASTER_LIST_BYTES:
        raise ExtractionError("Master list exceeds the size limit.")
    return content


def openssl(arguments, data):
    try:
        result = subprocess.run(["openssl", *arguments], input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=OPENSSL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        raise ExtractionError("OpenSSL exceeded the processing time limit.") from None
    if result.returncode or not result.stdout:
        raise ExtractionError("OpenSSL could not verify or decode the master list.")
    return result.stdout


def der_element(data, offset, end, tag):
    """Read the bounds of one definite-length DER element in its parent."""
    if offset + 2 > end or data[offset] != tag:
        raise ExtractionError("Invalid master-list structure.")
    length = data[offset + 1]
    start = offset + 2
    if length >= 128:
        count = length & 127
        if count == 0 or start + count > end or data[start] == 0:
            raise ExtractionError("Invalid master-list length.")
        length = int.from_bytes(data[start:start + count], "big")
        if length < 128:
            raise ExtractionError("Noncanonical master-list length.")
        start += count
    if length > end - start:
        raise ExtractionError("Truncated master-list element.")
    return start, start + length


MASTER_LIST_OID = bytes.fromhex("678108010102")
CONTENT_TYPE_ATTRIBUTE = bytes.fromhex("2a864886f70d010903")


def check_signer_content_type(cms, start, end):
    _, sid = der_element(cms, start, end, 0x02)
    if sid >= end or cms[sid] not in (0x30, 0x80):
        raise ExtractionError("Invalid master-list signer identifier.")
    _, digest = der_element(cms, sid, end, cms[sid])
    _, attributes = der_element(cms, digest, end, 0x30)
    offset, after_attributes = der_element(cms, attributes, end, 0xA0)
    found = False
    while offset < after_attributes:
        attribute, offset = der_element(cms, offset, after_attributes, 0x30)
        oid, values = der_element(cms, attribute, offset, 0x06)
        if cms[oid:values] == CONTENT_TYPE_ATTRIBUTE:
            first, after_set = der_element(cms, values, offset, 0x31)
            value, after_oid = der_element(cms, first, after_set, 0x06)
            if found or after_set != offset or after_oid != after_set or cms[value:after_oid] != MASTER_LIST_OID:
                raise ExtractionError("Invalid signed master-list content type.")
            found = True
    if not found:
        raise ExtractionError("Missing signed master-list content type.")


def check_master_list_content_type(cms):
    # RFC 5652 ContentInfo -> [0] EXPLICIT SignedData -> encapContentInfo.
    # Check the same DER envelope that will be passed to signature verification.
    start, end = der_element(cms, 0, len(cms), 0x30)
    oid, after_oid = der_element(cms, start, end, 0x06)
    wrapped, after_wrapper = der_element(cms, after_oid, end, 0xA0)
    signed, after_signed = der_element(cms, wrapped, after_wrapper, 0x30)
    if (end != len(cms) or after_wrapper != end or after_signed != after_wrapper
            or cms[oid:after_oid] != bytes.fromhex("2a864886f70d010702")):
        raise ExtractionError("Expected one CMS SignedData envelope.")
    version, after_version = der_element(cms, signed, after_signed, 0x02)
    if cms[version:after_version] != b"\x03":
        raise ExtractionError("Expected version 3 CMS SignedData.")
    _, after_algorithms = der_element(cms, after_version, after_signed, 0x31)
    content, after_content = der_element(cms, after_algorithms, after_signed, 0x30)
    oid, after_oid = der_element(cms, content, after_content, 0x06)
    # ICAO Doc 9303 Part 12 section 9.1, id-icao-cscaMasterList (2.23.136.1.1.2).
    if cms[oid:after_oid] != MASTER_LIST_OID:
        raise ExtractionError("Expected signed CSCA master-list content.")
    # The content designation must also occur in each signer's authenticated
    # attributes. OpenSSL subsequently verifies the signatures and content digest.
    _, signers = der_element(cms, after_content, after_signed, 0xA0)
    offset, end = der_element(cms, signers, after_signed, 0x31)
    if end != after_signed or offset == end:
        raise ExtractionError("Expected master-list signers.")
    while offset < end:
        signer, offset = der_element(cms, offset, end, 0x30)
        check_signer_content_type(cms, signer, offset)


def csca_authorization_extensions(cert):
    # Read the two CA authorization extensions from the TBSCertificate. OpenSSL
    # decodes the full X.509 object before we publish it. A link CA can have a
    # different issuer, so self-signature is deliberately not a condition here.
    start, end = der_element(cert, 0, len(cert), 0x30)
    offset, tbs_end = der_element(cert, start, end, 0x30)
    version, offset = der_element(cert, offset, tbs_end, 0xA0)
    if cert[version:offset] != b"\x02\x01\x02":
        raise ExtractionError("Expected a version 3 CA certificate.")
    # Serial, signature, issuer, validity, subject, subjectPublicKeyInfo.
    for tag in (0x02, 0x30, 0x30, 0x30, 0x30, 0x30):
        _, offset = der_element(cert, offset, tbs_end, tag)
    for tag in (0x81, 0x82):  # optional issuerUniqueID, subjectUniqueID
        if offset < tbs_end and cert[offset] == tag:
            _, offset = der_element(cert, offset, tbs_end, tag)
    wrapper, wrapper_end = der_element(cert, offset, tbs_end, 0xA3)
    offset, extensions_end = der_element(cert, wrapper, wrapper_end, 0x30)
    if extensions_end != wrapper_end or wrapper_end != tbs_end:
        raise ExtractionError("Invalid certificate extensions.")

    basic_constraints = b"\x55\x1d\x13"
    key_usage = b"\x55\x1d\x0f"
    required = {}
    while offset < extensions_end:
        extension, offset = der_element(cert, offset, extensions_end, 0x30)
        oid, field = der_element(cert, extension, offset, 0x06)
        identifier = cert[oid:field]
        if identifier not in (basic_constraints, key_usage):
            continue
        if field < offset and cert[field] == 0x01:
            flag, field = der_element(cert, field, offset, 0x01)
            if cert[flag:field] != b"\xff":
                raise ExtractionError("Invalid certificate extension criticality.")
        value, after_value = der_element(cert, field, offset, 0x04)
        if after_value != offset or identifier in required:
            raise ExtractionError("Invalid or duplicate certificate authorization extension.")
        required[identifier] = cert[value:after_value]

    if basic_constraints not in required or key_usage not in required:
        raise ExtractionError("Missing certificate authorization extensions.")
    return required[basic_constraints], required[key_usage]


def check_csca_usage(cert):
    constraints, usage = csca_authorization_extensions(cert)
    start, end = der_element(constraints, 0, len(constraints), 0x30)
    flag, after_ca = der_element(constraints, start, end, 0x01)
    if constraints[flag:after_ca] != b"\xff" or end != len(constraints):
        raise ExtractionError("Expected a CA certificate.")
    if after_ca < end:
        length, after_length = der_element(constraints, after_ca, end, 0x02)
        if (length == after_length or after_length != end or constraints[length] & 0x80
                or (after_length - length > 1 and constraints[length] == 0 and constraints[length + 1] < 128)):
            raise ExtractionError("Invalid CA path length constraint.")

    start, end = der_element(usage, 0, len(usage), 0x03)
    if (end != len(usage) or end - start not in (2, 3) or usage[start] > 7
            or usage[-1] & ((1 << usage[start]) - 1) or not usage[start + 1] & 0x04):
        raise ExtractionError("Expected certificate-signing key usage.")


def certificates(master_list):
    # -noverify skips signer chain building. The operator authenticates the
    # source separately. OpenSSL still checks the CMS signature and content.
    check_master_list_content_type(master_list)
    data = openssl(["cms", "-verify", "-noverify", "-binary", "-inform", "DER"], master_list)
    # ICAO CscaMasterList ::= SEQUENCE { version INTEGER (0), certList SET OF Certificate }
    start, end = der_element(data, 0, len(data), 0x30)
    version, after_version = der_element(data, start, end, 0x02)
    first, after_set = der_element(data, after_version, end, 0x31)
    if end != len(data) or data[version:after_version] != b"\0" or after_set != end or first == end:
        raise ExtractionError("Invalid or empty CSCA master list.")
    offset = first
    while offset < end:
        _, after_cert = der_element(data, offset, end, 0x30)
        if after_cert - offset > MAX_CERTIFICATE_BYTES:
            raise ExtractionError("Certificate exceeds the size limit.")
        yield data[offset:after_cert]
        offset = after_cert


def extract(path, destination):
    seen_der = set()
    seen_pem = set()
    # Publish a complete bundle in one rename, including when input is invalid
    # late in a multi-list file or another extraction runs concurrently.
    output = tempfile.NamedTemporaryFile(dir=destination.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            for index, master_list in enumerate(read_master_lists(path)):
                if index >= MAX_LISTS:
                    raise ExtractionError("Too many master lists.")
                for certificate in certificates(master_list):
                    fingerprint = hashlib.sha256(certificate).digest()
                    if fingerprint in seen_der:
                        continue
                    if len(seen_der) >= MAX_DISTINCT_CERTIFICATES:
                        raise ExtractionError("Too many distinct certificates.")
                    check_csca_usage(certificate)
                    pem = openssl(["x509", "-inform", "DER", "-outform", "PEM"], certificate)
                    seen_der.add(fingerprint)
                    pem_fingerprint = hashlib.sha256(pem).digest()
                    if pem_fingerprint not in seen_pem:
                        if output.tell() + len(pem) > MAX_BUNDLE_BYTES:
                            raise ExtractionError("Certificate bundle exceeds the size limit.")
                        output.write(pem)
                        seen_pem.add(pem_fingerprint)
        if not seen_pem:
            raise ExtractionError("No CSCA certificates found.")
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return len(seen_pem)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 extract.py <country.ml or master-lists.ldif>")
    try:
        count = extract(Path(sys.argv[1]), Path("masterList.pem"))
    except ExtractionError as error:
        sys.exit(str(error))
    except OSError:
        sys.exit("Could not read input, run OpenSSL, or write the certificate bundle.")
    print(f"Created masterList.pem with {count} unique certificates.")
