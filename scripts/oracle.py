#!/usr/bin/env python3
"""Generate a SHA-256 fingerprint of the 41 input/digest pairs with Python's OpenSSL."""
import hashlib
import json
from pathlib import Path
import re
import ssl

rdoge = Path(__file__).resolve().parents[2] / "rdoge"
source = (rdoge / "crates/consensus/tests/software_crypto.rs").read_text()
pairs = source.split("const CORE_SCRYPT_PAIRS:", 1)[1].split("];", 1)[0]
tests = re.findall(r'"([a-f0-9]{160})",\s*"([a-f0-9]{64})"', pairs)
assert len(tests) == 5
headers = [bytes.fromhex(raw) for raw, _ in tests]
block = bytes.fromhex((rdoge / "integrations/doge-utreexo/tests/data/1034384-block.hex").read_text())
headers += [block[475:555], bytes(80), b"\xff"*80, bytes(range(80))]
state = 0x12f7849bfea9ce02
mask = (1 << 64) - 1
for i in range(32):
    header = bytearray()
    for j in range(80):
        state ^= (state << 13) & mask
        state ^= state >> 7
        state ^= (state << 17) & mask
        header.append(state & 255)
    headers.append(bytes(header))
assert len(set(headers)) == 41
digests = [hashlib.scrypt(h, salt=h, n=1024, r=1, p=1, dklen=32) for h in headers]
for (_, display), digest in zip(tests, digests):
    assert bytes.fromhex(display) == digest[::-1]
fingerprint = hashlib.sha256(b"".join(h + d for h, d in zip(headers, digests))).hexdigest()
print(json.dumps(dict(library=ssl.OPENSSL_VERSION, samples=len(headers),
                      parent_digest=digests[5].hex(), vectors_sha256=fingerprint), indent=2))
