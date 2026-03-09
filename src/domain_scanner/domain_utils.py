from __future__ import annotations

from itertools import product
from typing import Iterable


def generate_three_letter_labels(letters: str = "abcdefghijklmnopqrstuvwxyz") -> Iterable[str]:
    for chars in product(letters, repeat=3):
        yield "".join(chars)


def build_fqdn(label: str, tld: str) -> str:
    return f"{label}.{tld}"
