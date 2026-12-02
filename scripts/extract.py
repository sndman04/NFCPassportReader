#!/usr/bin/env python3
"""Extract CSCA certificates from an independently authenticated master list."""
import base64
import binascii
import os
from pathlib import Path
import subprocess
import sys
import tempfile


class ExtractionError(ValueError):
    """A high-level diagnostic safe to display on the command line."""


def read_master_lists(path):
    if path.suffix.lower() == ".ml":
        yield path.read_bytes()
        return
    if path.suffix.lower() != ".ldif":
        raise ExtractionError("Expected an LDIF or ML file.")

    # RFC 2849 continuations remove exactly the initial folding space.
    fragments = []
    with path.open("rb") as stream:
        for line in stream:
            line = line.rstrip(b"\r\n")
            if line.startswith(b" "):
                if fragments:
                    fragments.append(line[1:])
                continue
            if fragments:
                yield decode_content(fragments)
                fragments = []
            attribute, separator, value = line.partition(b":")
            if attribute.lower() in (b"pkdmasterlistcontent", b"pkdmasterlistcontent;binary"):
                if separator != b":" or not value.startswith(b":"):
                    raise ExtractionError("Expected a base64 master-list attribute.")
                fragments = [value[1:].lstrip(b" ")]
        if fragments:
            yield decode_content(fragments)


def decode_content(fragments):
    try:
        content = base64.b64decode(b"".join(fragments), validate=True)
    except binascii.Error:
        raise ExtractionError("Invalid base64 master-list content.") from None
    if not content:
        raise ExtractionError("Empty master-list attribute.")
    return content


def openssl(arguments, data):
    result = subprocess.run(["openssl", *arguments], input=data, capture_output=True)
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
    _, after_version = der_element(cms, signed, after_signed, 0x02)
    _, after_algorithms = der_element(cms, after_version, after_signed, 0x31)
    content, after_content = der_element(cms, after_algorithms, after_signed, 0x30)
    oid, after_oid = der_element(cms, content, after_content, 0x06)
    # ICAO Doc 9303 Part 12 section 9.1, id-icao-cscaMasterList (2.23.136.1.1.2).
    if cms[oid:after_oid] != bytes.fromhex("678108010102"):
        raise ExtractionError("Expected signed CSCA master-list content.")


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
        yield openssl(["x509", "-inform", "DER", "-outform", "PEM"], data[offset:after_cert])
        offset = after_cert


def extract(path, destination):
    unique = set()
    # Publish a complete bundle in one rename, including when input is invalid
    # late in a multi-list file or another extraction runs concurrently.
    output = tempfile.NamedTemporaryFile(dir=destination.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            for master_list in read_master_lists(path):
                for pem in certificates(master_list):
                    if pem not in unique:
                        output.write(pem)
                        unique.add(pem)
        if not unique:
            raise ExtractionError("No CSCA certificates found.")
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return len(unique)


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
