"""CWE names, OWASP Top 10:2025 mapping and fix advice used to label findings."""
from __future__ import annotations

import re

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
}

_ADVICE = [
    ({89}, "Use parameterized queries (prepared statements) or the ORM's query builder and pass "
           "user input as bound parameters. Never build SQL by concatenating or formatting strings "
           "with user input. Give the application's database account only the permissions it needs."),
    ({79, 80, 116}, "Encode output for the place it is written (HTML body, attribute, JavaScript or "
                    "URL). Keep the template engine's auto-escaping on, do not write raw request data "
                    "into responses, and clean any HTML you must accept with a proven sanitizer "
                    "library. A Content-Security-Policy header adds a second layer of protection."),
    ({77, 78, 88}, "Do not pass user input to a shell. Use a library function instead of running a "
                   "command, or start the program with an argument list and no shell (for example "
                   "shell=False) after checking the input against an allow-list."),
    ({94, 95, 96, 917, 1336}, "Never pass user input to eval, exec, Function(), expression languages "
                              "or template-rendering functions. Parse data with safe parsers such as "
                              "JSON, or map the input to a fixed set of allowed operations."),
    ({22, 23, 36, 73, 98}, "Do not build file paths or include targets from user input. Map the "
                           "user's choice to an allow-list of known files, or normalize the path and "
                           "check that it stays inside the intended folder."),
    ({502}, "Do not deserialize untrusted data with native serializers (pickle, Java "
            "ObjectInputStream, PHP unserialize, .NET BinaryFormatter, unsafe YAML loaders). Use a "
            "data-only format such as JSON with validation, or sign the data and verify it first."),
    ({326, 327, 328, 329, 916, 759, 760}, "Use current algorithms: AES-GCM for encryption, SHA-256 "
                                          "or stronger for integrity checks, and Argon2id, bcrypt, "
                                          "scrypt or PBKDF2 for passwords. Avoid MD5, SHA-1, DES, "
                                          "3DES, RC4 and ECB mode."),
    ({330, 338}, "Use a cryptographically secure random generator for tokens, passwords and keys, for "
                 "example Python's secrets module, Java SecureRandom or Node's crypto.randomBytes."),
    ({259, 798, 321, 522, 256, 260}, "Remove the secret from the source code and rotate it, because "
                                     "anyone with access to the code or its history can read it. "
                                     "Load secrets at runtime from environment variables or a "
                                     "secrets manager."),
    ({601}, "Redirect only to relative paths or to an allow-list of trusted domains. Do not redirect "
            "to a URL taken directly from the request."),
    ({918}, "Check outbound URLs against an allow-list of hosts and schemes, block internal and cloud "
            "metadata addresses, and do not let users control the full URL of server-side requests."),
    ({611, 776}, "Disable DTDs and external entity resolution in the XML parser, or use a parser that "
                 "is safe by default (for example defusedxml in Python)."),
    ({352}, "Turn on the framework's CSRF protection (anti-CSRF tokens) for every state-changing "
            "request and set the SameSite attribute on session cookies."),
    ({319, 311, 312}, "Protect sensitive data in transit with HTTPS/TLS and encrypt it at rest. "
                      "Redirect plain HTTP to HTTPS."),
    ({295}, "Keep TLS certificate verification turned on. Do not disable verification or accept all "
            "certificates, even for testing code that may reach production."),
    ({489, 215, 11}, "Turn off debug mode and detailed error pages in production, and read this "
                     "setting from environment-specific configuration."),
    ({614, 1004, 1275}, "Set the Secure, HttpOnly and SameSite attributes on session and "
                        "authentication cookies."),
    ({284, 285, 639, 862, 863}, "Check on every request that the current user is allowed to perform "
                                "the action or read the object, using one central authorization "
                                "mechanism."),
    ({250, 269}, "Run the application with the fewest privileges it needs, for example as a non-root "
                 "user inside containers."),
    ({605, 668}, "Bind services to a specific interface (for example 127.0.0.1) unless they must be "
                 "reachable from the network, and protect exposed services with authentication and "
                 "a firewall."),
    ({117, 532}, "Do not write secrets or personal data to logs, and remove line breaks from user "
                 "input before logging it."),
    ({209, 390, 391, 396, 397, 703, 754, 755}, "Handle errors deliberately: catch specific "
                                               "exceptions, log them, and fail safely. Do not "
                                               "silently ignore errors or show stack traces to "
                                               "users."),
    ({400, 1333}, "Limit input size and avoid regular expressions with nested quantifiers on user "
                  "input, or use a regex engine with linear-time matching."),
    ({1321}, "Do not merge user-controlled objects without filtering keys such as __proto__, "
             "constructor and prototype. Use Map or Object.create(null) for user-keyed data."),
    ({915}, "Copy only an explicit allow-list of fields from the request into your models."),
    ({943}, "Check input types and use the database driver's query builders. Do not pass raw request "
            "objects into queries."),
    ({90, 643}, "Use parameterized APIs or escape special characters in user input before building "
                "LDAP or XPath queries."),
    ({434}, "Check file type and size, store uploads outside the web root under generated names, and "
            "never execute uploaded files."),
    ({377}, "Create temporary files with secure functions (for example tempfile.mkstemp) instead of "
            "fixed or predictable names."),
    ({276, 732}, "Give files and resources only the permissions they need."),
    ({942}, "Allow only trusted origins in the CORS policy. Never combine a wildcard origin with "
            "credentials."),
    ({345, 353, 494, 829}, "Verify the integrity of code you load from elsewhere: use Subresource "
                           "Integrity for scripts, and pin dependencies, images and CI actions to "
                           "fixed versions or digests."),
    ({384, 613}, "Create a new session ID after login and expire idle sessions."),
    ({287, 306, 307, 521}, "Require authentication for sensitive functions, limit login attempts and "
                           "enforce a strong password policy."),
    ({1035, 1104, 1357, 1395, 937}, "Upgrade the package to a version that fixes the vulnerability "
                                    "(see \"Fixed in\"), then retest. Remove the package if it is "
                                    "no longer needed."),
]
ADVICE_BY_CWE = {cwe: text for cwes, text in _ADVICE for cwe in cwes}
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
    if cwe and cwe in ADVICE_BY_CWE:
        return ADVICE_BY_CWE[cwe]
    return DEFAULT_SECURITY_ADVICE if security else DEFAULT_QUALITY_ADVICE


def humanize(identifier: str) -> str:
    """Turn 'avoid-pickle' or 'hardcoded_sql_expressions' into 'Avoid pickle'."""
    text = re.sub(r"[-_]+", " ", identifier.rsplit(".", 1)[-1]).strip()
    return text[:1].upper() + text[1:] if text else identifier
