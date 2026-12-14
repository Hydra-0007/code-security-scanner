"""CWE names, OWASP Top 10:2025 mapping and fix advice used to label findings."""
from __future__ import annotations

import re

from . import guidance

OWASP_2025_NAMES = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}

# CWEs mapped to each OWASP Top 10:2025 category, copied from the "List of Mapped CWEs"
# section of each category page at https://owasp.org/Top10/2025/ (CC BY-SA 4.0).
OWASP_2025_CWES = {
    "A01": frozenset({
        22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359,
        377, 379, 402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668,
        732, 749, 862, 863, 918, 922, 1275,
    }),
    "A02": frozenset({
        5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174,
    }),
    "A03": frozenset({447, 477, 1035, 1104, 1329, 1357, 1395}),
    "A04": frozenset({
        261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332,
        334, 335, 336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241,
    }),
    "A05": frozenset({
        20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99,
        103, 104, 112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644,
        917,
    }),
    "A06": frozenset({
        73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444,
        451, 454, 472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676,
        693, 799, 807, 841, 1021, 1022, 1125,
    }),
    "A07": frozenset({
        258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303,
        304, 305, 306, 307, 308, 309, 346, 350, 384, 521, 613, 620, 640, 798, 940, 941,
        1390, 1391, 1392, 1393,
    }),
    "A08": frozenset({345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926}),
    "A09": frozenset({117, 221, 223, 532, 778}),
    "A10": frozenset({
        209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476,
        478, 484, 550, 636, 703, 754, 755, 756,
    }),
}

# Older OWASP editions used in rule metadata, translated to the closest 2025 category.
_OWASP_2021_TO_2025 = {
    1: "A01", 2: "A04", 3: "A05", 4: "A06", 5: "A02",
    6: "A03", 7: "A07", 8: "A08", 9: "A09", 10: "A01",
}
_OWASP_2017_TO_2025 = {
    1: "A05", 2: "A07", 3: "A04", 4: "A02", 5: "A01",
    6: "A02", 7: "A05", 8: "A08", 9: "A03", 10: "A09",
}

CWE_TITLES = {
    20: "Improper Input Validation",
    22: "Path Traversal",
    23: "Path Traversal",
    73: "External Control of File Path",
    74: "Injection",
    77: "Command Injection",
    78: "OS Command Injection",
    79: "Cross-Site Scripting (XSS)",
    80: "Cross-Site Scripting (XSS)",
    88: "Argument Injection",
    89: "SQL Injection",
    90: "LDAP Injection",
    91: "XML Injection",
    93: "CRLF Injection",
    94: "Code Injection",
    95: "Code Injection (eval)",
    96: "Template or Static Code Injection",
    98: "File Inclusion",
    113: "HTTP Response Splitting",
    116: "Improper Output Encoding",
    117: "Log Injection",
    200: "Sensitive Information Exposure",
    209: "Information Leak Through Error Messages",
    215: "Debug Information Exposure",
    250: "Execution with Unnecessary Privileges",
    256: "Plaintext Password Storage",
    259: "Hardcoded Password",
    269: "Improper Privilege Management",
    276: "Incorrect Default Permissions",
    284: "Improper Access Control",
    285: "Improper Authorization",
    287: "Improper Authentication",
    295: "Improper Certificate Validation",
    306: "Missing Authentication",
    311: "Missing Encryption of Sensitive Data",
    312: "Cleartext Storage of Sensitive Data",
    319: "Cleartext Transmission",
    321: "Hardcoded Cryptographic Key",
    326: "Inadequate Encryption Strength",
    327: "Broken or Risky Cryptography",
    328: "Weak Hash Algorithm",
    329: "Predictable Initialization Vector",
    330: "Insufficiently Random Values",
    338: "Weak Random Number Generator",
    345: "Insufficient Verification of Data Authenticity",
    347: "Improper Signature Verification",
    352: "Cross-Site Request Forgery (CSRF)",
    377: "Insecure Temporary File",
    384: "Session Fixation",
    400: "Uncontrolled Resource Consumption",
    434: "Unrestricted File Upload",
    489: "Debug Mode Enabled",
    494: "Download Without Integrity Check",
    502: "Insecure Deserialization",
    521: "Weak Password Requirements",
    522: "Insufficiently Protected Credentials",
    532: "Sensitive Data in Logs",
    601: "Open Redirect",
    605: "Binding to All Network Interfaces",
    611: "XML External Entity (XXE)",
    613: "Insufficient Session Expiration",
    614: "Cookie Without Secure Flag",
    639: "Insecure Direct Object Reference (IDOR)",
    643: "XPath Injection",
    668: "Resource Exposed to Wrong Sphere",
    676: "Use of Dangerous Function",
    703: "Improper Error Handling",
    732: "Incorrect Permission Assignment",
    754: "Missing Check for Unusual Conditions",
    776: "XML Entity Expansion",
    798: "Hardcoded Credentials",
    829: "Inclusion of Untrusted Functionality",
    862: "Missing Authorization",
    863: "Incorrect Authorization",
    915: "Mass Assignment",
    916: "Weak Password Hashing",
    917: "Expression Language Injection",
    918: "Server-Side Request Forgery (SSRF)",
    942: "Permissive CORS Policy",
    943: "NoSQL Injection",
    1004: "Cookie Without HttpOnly Flag",
    1021: "Clickjacking",
    1104: "Unmaintained Third-Party Component",
    1236: "CSV Injection",
    1275: "Cookie With Weak SameSite Setting",
    1321: "Prototype Pollution",
    1333: "Regular Expression Denial of Service (ReDoS)",
    1336: "Template Injection",
    1357: "Untrustworthy Component",
    1395: "Vulnerable Third-Party Component",
    # Added together with the summary, impact and remediation texts in guidance.py.
    11: "Debug Mode Enabled",
    119: "Buffer Overflow",
    120: "Buffer Overflow",
    125: "Out-of-Bounds Read",
    134: "Externally Controlled Format String",
    183: "Permissive CORS Policy",
    242: "Use of Dangerous Function",
    297: "Certificate Host Name Not Checked",
    300: "Connection Open to Interception",
    307: "No Limit on Login Attempts",
    310: "Broken or Risky Cryptography",
    320: "Key Management Weakness",
    322: "SSH Host Key Not Checked",
    323: "Nonce or Key Reuse",
    346: "Origin Validation Error",
    353: "Missing Integrity Check",
    362: "Race Condition",
    367: "Race Condition",
    415: "Double Free",
    416: "Use After Free",
    441: "Server-Side Request Forgery (SSRF)",
    470: "Unsafe Reflection",
    477: "Use of Obsolete Function",
    523: "Unprotected Transport of Credentials",
    538: "Sensitive Information in Accessible Files",
    540: "Sensitive Information in Source Code",
    548: "Directory Listing",
    778: "Insufficient Logging",
    780: "RSA Without OAEP Padding",
    787: "Out-of-Bounds Write",
    922: "Insecure Storage of Sensitive Information",
    1204: "Weak Initialization Vector",
    1323: "Tracing Enabled",
    1390: "Weak Authentication",
    1391: "Weak Credentials",
    1392: "Default Credentials",
    1393: "Default Password",
}

DEFAULT_SECURITY_ADVICE = (
    "Review the code at this location and apply the fix described in the finding and its references."
)
DEFAULT_QUALITY_ADVICE = "Follow the recommendation in the description to make the code easier to maintain."

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_OWASP_RE = re.compile(r"A(\d{1,2}):(\d{4})")

# Rule names that clearly describe the weakness, used when the rule's own CWE label is wrong.
_KEYWORD_CWES = [
    (re.compile(r"sqli(?![a-z])|sql[-_]?inject|tainted[-_]sql|raw[-_]?sql|sql[-_]string|"
                r"formatted[-_]sql|string[-_]formatted[-_]query|sql[-_]query|execute[-_]raw[-_]query"), 89),
    (re.compile(r"\bxss\b|[-_.]xss|raw[-_]html|html[-_]format|echoed[-_]request|direct[-_]response[-_]"
                r"write|response[-_]?writer|innerhtml|dangerouslysetinnerhtml"), 79),
    (re.compile(r"command[-_]injection|subprocess[-_]injection|tainted[-_]exec|shell[-_]injection"), 78),
    (re.compile(r"nosql"), 943),
    (re.compile(r"path[-_]traversal|directory[-_]traversal"), 22),
    (re.compile(r"\bssrf\b|[-_.]ssrf"), 918),
    (re.compile(r"open[-_]redirect"), 601),
    (re.compile(r"\bxxe\b|[-_.]xxe"), 611),
    # These rules are labelled CWE-915 (mass assignment), which gives the wrong title and impact.
    (re.compile(r"prototype[-_]pollution"), 1321),
]


def cwe_numbers(values) -> list[int]:
    """Extract CWE numbers from strings like 'CWE-89: ...', ints, or lists of those."""
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        values = [values]
    numbers: list[int] = []
    for value in values:
        if isinstance(value, int):
            numbers.append(value)
            continue
        for match in _CWE_RE.findall(str(value)):
            numbers.append(int(match))
    return list(dict.fromkeys(numbers))


def primary_cwe(rule_id: str, cwes: list[int]) -> int | None:
    """Pick the CWE that best describes a finding, correcting obviously wrong rule labels."""
    rule = rule_id.lower()
    for pattern, cwe in _KEYWORD_CWES:
        if pattern.search(rule):
            return cwe
    return cwes[0] if cwes else None


def owasp_2025(cwe: int | None, owasp_labels=None) -> str:
    """Return a label such as 'A05:2025 - Injection', or '' when nothing matches."""
    if cwe is not None:
        for code, members in OWASP_2025_CWES.items():
            if cwe in members:
                return f"{code}:2025 - {OWASP_2025_NAMES[code]}"
    labels = owasp_labels if isinstance(owasp_labels, (list, tuple)) else [owasp_labels or ""]
    best = None
    for label in labels:
        match = _OWASP_RE.search(str(label))
        if not match:
            continue
        number, year = int(match.group(1)), match.group(2)
        if year == "2025" and f"A{number:02d}" in OWASP_2025_NAMES:
            best = f"A{number:02d}"
            break
        if year == "2021" and number in _OWASP_2021_TO_2025:
            best = _OWASP_2021_TO_2025[number]
        elif year == "2017" and best is None and number in _OWASP_2017_TO_2025:
            best = _OWASP_2017_TO_2025[number]
    return f"{best}:2025 - {OWASP_2025_NAMES[best]}" if best else ""


def cwe_label(cwe: int | None) -> str:
    return f"CWE-{cwe}" if cwe else ""


def title_for(cwe: int | None, fallback: str) -> str:
    if cwe and cwe in CWE_TITLES:
        return CWE_TITLES[cwe]
    return fallback


def advice_for(cwe: int | None, security: bool = True) -> str:
    text = guidance.remediation_text(cwe)
    if text:
        return text
    return DEFAULT_SECURITY_ADVICE if security else DEFAULT_QUALITY_ADVICE


def humanize(identifier: str) -> str:
    """Turn 'avoid-pickle' or 'hardcoded_sql_expressions' into 'Avoid pickle'."""
    text = re.sub(r"[-_]+", " ", identifier.rsplit(".", 1)[-1]).strip()
    return text[:1].upper() + text[1:] if text else identifier
