#!/usr/bin/env python3
"""Writes the private keys of RFC 9881 appendix C as PEM files, de-indented and otherwise untouched.

    python3 extract.py rfc9881.txt

rfc9881.txt is the text rendering of the RFC: https://www.rfc-editor.org/rfc/rfc9881.txt
"""

import os
import re
import sys

NAMES = {
    'C.1.1.1.': ['ml-dsa-44-seed.pem'],
    'C.1.1.2.': ['ml-dsa-44-expanded-key.pem'],
    'C.1.1.3.': ['ml-dsa-44-both.pem'],
    'C.1.2.1.': ['ml-dsa-65-seed.pem'],
    'C.1.2.2.': ['ml-dsa-65-expanded-key.pem'],
    'C.1.2.3.': ['ml-dsa-65-both.pem'],
    'C.1.3.1.': ['ml-dsa-87-seed.pem'],
    'C.1.3.2.': ['ml-dsa-87-expanded-key.pem'],
    'C.1.3.3.': ['ml-dsa-87-both.pem'],
    'C.4.': [
        'inconsistent-both.pem',
        'inconsistent-expanded-key-tr.pem',
        'inconsistent-expanded-key-t0.pem',
    ],
}

section = None
pem = None
found = {}
with open(sys.argv[1], encoding='utf-8') as rfc:
    for line in rfc:
        heading = re.match(r'^(C\.[0-9.]+)\s', line)
        if heading:
            section = heading.group(1)
        text = line.strip()
        if text == '-----BEGIN PRIVATE KEY-----':
            pem = [text]
        elif pem is not None and text == '-----END PRIVATE KEY-----':
            pem.append(text)
            found.setdefault(section, []).append('\n'.join(pem) + '\n')
            pem = None
        elif pem is not None and re.fullmatch(r'[A-Za-z0-9+/=]+', text):
            pem.append(text)

directory = os.path.dirname(os.path.abspath(__file__))
for section, names in NAMES.items():
    keys = found.get(section, [])
    if len(keys) != len(names):
        sys.exit(f'{section}: {len(keys)} private keys found, {len(names)} expected')
    for name, key in zip(names, keys):
        with open(os.path.join(directory, name), 'w', encoding='ascii') as out:
            out.write(key)
        print(f'{name} written')
