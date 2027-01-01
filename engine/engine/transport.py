"""The transport of an https address: what its handshake accepts and what its certificate says.

Up to three handshakes and no request: one that reads the certificate, one that offers only TLS 1.0 and 1.1,
one that asks the certificate to chain to an authority. Nothing is sent after a handshake.

The certificate is read here, from its bytes, with the standard library only: the few fields the
check judges, and nothing else. A certificate this reader cannot follow is said, and not judged.
"""
import calendar
import ipaddress
import time
import urllib.parse

from .core import OutOfScope, check, seen

# The signature algorithms a certificate may name, by their object identifier.
SIGNATURES = {"1.2.840.113549.1.1.2": "md2-rsa", "1.2.840.113549.1.1.4": "md5-rsa", "1.2.840.113549.1.1.5": "sha1-rsa",
              "1.2.840.113549.1.1.11": "sha256-rsa", "1.2.840.113549.1.1.12": "sha384-rsa", "1.2.840.113549.1.1.13": "sha512-rsa",
              "1.2.840.113549.1.1.10": "rsa-pss", "1.2.840.10045.4.1": "sha1-ecdsa", "1.2.840.10045.4.3.2": "sha256-ecdsa",
              "1.2.840.10045.4.3.3": "sha384-ecdsa", "1.2.840.10045.4.3.4": "sha512-ecdsa", "1.3.101.112": "ed25519"}
BROKEN = ("md2-rsa", "md5-rsa", "sha1-rsa", "sha1-ecdsa")       # the hashes a signature may no longer rest on
RSA, RSA_BITS = "1.2.840.113549.1.1.1", 2048
KEYS = {RSA: "rsa", "1.2.840.10045.2.1": "ec", "1.3.101.112": "ed25519"}
COMMON_NAME, ALTERNATIVE_NAMES = "2.5.4.3", "2.5.29.17"


class Unreadable(ValueError):
    """Bytes that are not the certificate this reader follows."""


def piece(data, at, end):
    """One element of a DER structure: its tag, where its content starts and where it ends."""
    if at + 2 > end:
        raise Unreadable
    tag, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        width = size & 0x7F
        if not 1 <= width <= 4 or at + width > end:
            raise Unreadable
        size, at = int.from_bytes(data[at:at + width], "big"), at + width
    if at + size > end:
        raise Unreadable
    return tag, at, at + size


def pieces(data, start, end):
    out = []
    while start < end:
        tag, begin, stop = piece(data, start, end)
        out.append((tag, begin, stop))
        start = stop
    return out


def dotted(raw):
    """An object identifier as 1.2.840..."""
    if not raw:
        raise Unreadable
    numbers, value = [raw[0] // 40, raw[0] % 40], 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            numbers.append(value)
            value = 0
    return ".".join(str(number) for number in numbers)


def moment(data, tag, start, end):
    """A date of a certificate, in seconds: two digits of year until 2049, four after."""
    text = data[start:end].decode("ascii", "replace")
    try:
        if tag == 0x17:
            year = int(text[:2])
            return calendar.timegm(time.strptime(("20" if year < 50 else "19") + text, "%Y%m%d%H%M%SZ"))
        return calendar.timegm(time.strptime(text, "%Y%m%d%H%M%SZ"))
    except ValueError:
        raise Unreadable from None


def common_name(data, start, end):
    """The common name of a subject or an issuer, for a person to read. It is never matched to an address."""
    for _, set_start, set_end in pieces(data, start, end):
        for _, pair_start, pair_end in pieces(data, set_start, set_end):
            parts = pieces(data, pair_start, pair_end)
            if len(parts) == 2 and dotted(data[parts[0][1]:parts[0][2]]) == COMMON_NAME:
                return data[parts[1][1]:parts[1][2]].decode("utf-8", "replace")
    return ""


def read(data):
    """What the check judges of a certificate given as DER: subject, issuer, whether it signed itself,
    its dates, the names it is valid for, its signature algorithm, its key and the size of an RSA key."""
    try:
        _, start, end = piece(data, 0, len(data))
        body, algorithm = pieces(data, start, end)[:2]
        fields = pieces(data, body[1], body[2])
        if fields and fields[0][0] == 0xA0:
            fields = fields[1:]                         # the version
        _, _, issuer, validity, subject, key = fields[:6]
        first, last = pieces(data, validity[1], validity[2])[:2]
        signature = dotted(data[slice(*pieces(data, algorithm[1], algorithm[2])[0][1:])])
        key_algorithm, key_bits = pieces(data, key[1], key[2])[:2]
        kind, bits = dotted(data[slice(*pieces(data, key_algorithm[1], key_algorithm[2])[0][1:])]), 0
        if kind == RSA:
            inner = piece(data, key_bits[1] + 1, key_bits[2])           # after the count of unused bits
            modulus = pieces(data, inner[1], inner[2])[0]
            bits = int.from_bytes(data[modulus[1]:modulus[2]], "big").bit_length()
        names, addresses = [], []
        for tag, ext_start, ext_end in fields[6:]:
            if tag != 0xA3:
                continue
            for _, one_start, one_end in pieces(data, *piece(data, ext_start, ext_end)[1:]):
                parts = pieces(data, one_start, one_end)
                if dotted(data[parts[0][1]:parts[0][2]]) != ALTERNATIVE_NAMES:
                    continue
                for kind_of, name_start, name_end in pieces(data, *piece(data, parts[-1][1], parts[-1][2])[1:]):
                    if kind_of == 0x82:
                        names.append(data[name_start:name_end].decode("ascii", "replace").lower())
                    elif kind_of == 0x87 and name_end - name_start in (4, 16):
                        addresses.append(str(ipaddress.ip_address(data[name_start:name_end])))
        return {"subject": common_name(data, subject[1], subject[2]), "issuer": common_name(data, issuer[1], issuer[2]),
                "self": data[subject[1]:subject[2]] == data[issuer[1]:issuer[2]],
                "since": moment(data, first[0], first[1], first[2]), "until": moment(data, last[0], last[1], last[2]),
                "names": names + addresses, "signature": SIGNATURES.get(signature, "unknown"), "key": KEYS.get(kind, "unknown"), "bits": bits}
    except (Unreadable, IndexError, ValueError):
        return None


def names_it(host, names):
    """Whether a certificate is valid for a host: one of its alternative names is the host, or covers it
    with a star in place of its first label. An address is matched as an address."""
    host = host.lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(host)) in names
    except ValueError:
        pass
    for name in names:
        if name == host or (name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]):
            return True
    return False


def day(stamp):
    return time.strftime("%Y-%m-%d", time.gmtime(stamp))


@check("server.tls")
def transport(run):
    address = run.known["secure"]
    host = urllib.parse.urlsplit(address).hostname or ""
    first = run.client.handshake(address, note="a TLS handshake: the certificate is read")
    if not first.ok:
        run.limit("srv.tls", "reachable", False, seen("UNREACHABLE", error=first.error), [first.evidence])
        return
    shown = [first.evidence]
    try:
        old = run.client.handshake(address, note="a TLS handshake that offers only TLS 1.0 and 1.1", deprecated=True)
    except OutOfScope:
        old = None
    if old is not None and not old.offered:
        # This engine could not offer a deprecated protocol: the target was not asked, so nothing held.
        run.limit("srv.tls", "offered", False, seen("OLD_PROTOCOL_NOT_OFFERED"), [old.evidence])
    elif old is not None:
        run.verdict("srv.tls", "legacy", not old.ok, seen("OLD_PROTOCOL_ACCEPTED", protocol=old.protocol), [old.evidence])
    found = read(first.certificate)
    if found is None:
        run.limit("srv.tls", "readable", False, seen("CERT_UNREADABLE"), shown)
        return
    now = time.time()
    inside = found["since"] <= now <= found["until"]
    run.verdict("srv.tls", "validity", inside, seen("CERT_OUTSIDE_DATES", since=day(found["since"]), until=day(found["until"])), shown)
    run.verdict("srv.tls", "name", names_it(host, found["names"]), seen("CERT_NAME_MISMATCH", asked=host, names=found["names"]), shown)
    weak_key = found["key"] == "rsa" and found["bits"] < RSA_BITS
    run.verdict("srv.tls", "key", not weak_key, seen("CERT_KEY_WEAK", algorithm=found["key"], bits=found["bits"]), shown)
    broken = found["signature"] in BROKEN
    run.verdict("srv.tls", "signature", not broken, seen("CERT_SIGNATURE_WEAK", algorithm=found["signature"]), shown)
    if not inside or broken:
        return                          # a chain past its dates or signed with a broken hash is not followed: said above
    if found["self"]:
        # Signed by itself: no authority answers for it, whether or not the person declared it to reach the target.
        run.verdict("srv.tls", "trusted", False, seen("CERT_SELF_SIGNED", subject=found["subject"]), shown)
        return
    try:
        chained = run.client.handshake(address, note="a TLS handshake: the certificate must chain to an authority", verify=True)
    except OutOfScope:
        return
    unknown = seen("CERT_AUTHORITY_UNKNOWN", issuer=found["issuer"])
    if chained.ok:
        run.verdict("srv.tls", "trusted", True, unknown, [chained.evidence])
    elif chained.untrusted:
        # Signed by an authority this engine does not know: an internal one is sound once it is declared.
        run.limit("srv.tls", "authority", False, unknown, [chained.evidence])
    else:
        run.limit("srv.tls", "reachable", False, seen("UNREACHABLE", error=chained.error), [chained.evidence])
