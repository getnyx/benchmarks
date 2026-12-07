"""Vulnerability classes and CWE families.

Every dataset labels its cases with a class (or a CWE), and every scanner names
its findings in its own vocabulary. Scoring needs a shared vocabulary, so both
sides are mapped onto the canonical classes below.

A class owns a *family* of CWEs: its own CWE plus the narrower descendants that
name the same weakness. The families follow BenchProctor's scorer 2.0
(SCORING.md, section 2), which derives them from MITRE's Research Concepts view
(CWE-1000). A finding "names" a class when any CWE it carries is in the class's
family. Parents never count: a finding that only says CWE-20 (improper input
validation) names no injection class.
"""

from __future__ import annotations

# class id -> (title, primary CWE, family)
CLASSES: dict[str, tuple[str, int, tuple[int, ...]]] = {
    "path_traversal": ("Path traversal", 22, tuple(range(22, 41))),
    "cmdi": ("OS command injection", 78, (78,)),
    "xss": ("Cross-site scripting", 79, tuple(range(79, 88))),
    "sqli": ("SQL injection", 89, (89, 564)),
    "ldapi": ("LDAP injection", 90, (90,)),
    "codeinj": ("Code injection", 94, (94, 95, 96, 97, 1336)),
    "buffer_overflow": ("Stack buffer overflow", 121, (121,)),
    "heap_buffer_overflow": ("Heap buffer overflow", 122, (122,)),
    "buffer_overread": ("Buffer over-read", 126, (126,)),
    "intoverflow": ("Integer overflow", 190, (190, 680)),
    "weakcipher": ("Broken or risky cipher", 327, (327, 780, 1240)),
    "weakhash": ("Weak hash", 328, (328, 759, 760, 916)),
    "weakrand": ("Weak randomness", 330, (330, 331, 332, 333, 334, 335, 336, 337, 338, 339, 340, 341, 342, 343, 1241)),
    "memory_leak": ("Memory leak", 401, (401,)),
    "double_free": ("Double free", 415, (415,)),
    "use_after_free": ("Use after free", 416, (416,)),
    "uninit_variable": ("Uninitialized variable", 457, (457,)),
    "null_deref": ("NULL pointer dereference", 476, (476,)),
    "trustbound": ("Trust boundary violation", 501, (501,)),
    "deserial": ("Unsafe deserialization", 502, (502,)),
    "redirect": ("Open redirect", 601, (601,)),
    "xxe": ("XML external entity", 611, (611,)),
    "securecookie": ("Cookie without Secure flag", 614, (614,)),
    "xpathi": ("XPath injection", 643, (643,)),
    "ssrf": ("Server-side request forgery", 918, (918,)),
    # Classes that appear in Nyx's first-party corpus but not in the CWE-family
    # table above. They are scored the same way, by class id.
    "header_injection": ("HTTP header injection", 113, (113, 644)),
    "ssti": ("Server-side template injection", 1336, ()),
    "format_string": ("Format string", 134, (134,)),
    "prototype_pollution": ("Prototype pollution", 1321, (1321,)),
    "nosqli": ("NoSQL injection", 943, (943,)),
    "log_injection": ("Log injection", 117, (117,)),
    "auth": ("Missing authorization", 862, (285, 639, 862, 863)),
    "data_exfil": ("Sensitive data exposure", 200, (200, 201, 359, 532)),
    "resource": ("Resource lifecycle", 772, (772, 775, 404)),
    "redos": ("Regular expression denial of service", 1333, (1333,)),
}

_CWE_TO_CLASS: dict[int, str] = {}
for _cls, (_title, _primary, _family) in CLASSES.items():
    for _cwe in _family:
        # First owner wins; families are disjoint for the scored classes.
        _CWE_TO_CLASS.setdefault(_cwe, _cls)


def class_for_cwe(cwe: int | str | None) -> str | None:
    """Return the canonical class whose family contains ``cwe``."""
    n = parse_cwe(cwe)
    return _CWE_TO_CLASS.get(n) if n is not None else None


def parse_cwe(value: int | str | None) -> int | None:
    """Parse ``CWE-89``, ``cwe-089``, ``89`` or ``CWE-89: SQL Injection``."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip().lower()
    if s.startswith("external/cwe/"):
        s = s[len("external/cwe/"):]
    if s.startswith("cwe"):
        s = s[3:].lstrip("-_: ")
    digits = ""
    for ch in s:
        if ch.isdigit():
            digits += ch
        else:
            break
    return int(digits) if digits else None


def title(cls: str) -> str:
    return CLASSES[cls][0] if cls in CLASSES else cls


# Dataset vocabularies -> canonical class ids.
OWASP_JAVA_CATEGORIES = {
    "pathtraver": "path_traversal",
    "cmdi": "cmdi",
    "xss": "xss",
    "sqli": "sqli",
    "ldapi": "ldapi",
    "xpathi": "xpathi",
    "crypto": "weakcipher",
    "hash": "weakhash",
    "weakrand": "weakrand",
    "securecookie": "securecookie",
    "trustbound": "trustbound",
}

OWASP_PYTHON_CATEGORIES = {
    **OWASP_JAVA_CATEGORIES,
    "codeinj": "codeinj",
    "deserialization": "deserial",
    "redirect": "redirect",
    "xxe": "xxe",
}

BENCHPROCTOR_CATEGORIES = {
    "pathtraver": "path_traversal",
    "codeinj": "codeinj",
    "deserial": "deserial",
    "redirect": "redirect",
    **{k: k for k in CLASSES},
}

NYX_CORPUS_CLASSES = {
    "cmdi": "cmdi",
    "path_traversal": "path_traversal",
    "sqli": "sqli",
    "sql_injection": "sqli",
    "auth": "auth",
    "xss": "xss",
    "ssrf": "ssrf",
    "open_redirect": "redirect",
    "code_injection": "codeinj",
    "code_exec": "codeinj",
    "deser": "deserial",
    "deserialization": "deserial",
    "data_exfil": "data_exfil",
    "resource": "resource",
    "buffer_overflow": "buffer_overflow",
    "fmt_string": "format_string",
    "memory_safety": "memory_safety",
    "memory": "memory_safety",
    "crypto": "weakcipher",
    "insecure_config": "insecure_config",
    "xxe": "xxe",
    "reflection": "codeinj",
    "secrets": "secrets",
    "prototype": "prototype_pollution",
}
