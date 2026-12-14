"""Summary, impact and remediation texts for each type of weakness.

The report shows these three texts for every security finding. The text is chosen by the
finding's CWE number. A CWE without its own text falls back to the text for its OWASP
Top 10:2025 category, and a finding with neither falls back to a general text.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

RISKY_IMPORT_TITLE = "Risky module imported"
SEE_NOTES = "Apply the fix described in the scanner notes above."


@dataclass(frozen=True)
class Guidance:
    summary: str  # what the weakness is, in plain language
    impact: str  # what can happen if it is exploited
    impact_short: str  # one line for summary tables
    remediation: tuple[str, ...]  # fix steps, most important first
    specific: bool = True  # False for the general OWASP-category and fallback texts


BY_CWE: dict[int, Guidance] = {}


def _define(cwes: set[int], *, summary: str, impact: str, short: str, fix: list[str]) -> None:
    guidance = Guidance(summary, impact, short, tuple(fix))
    for cwe in cwes:
        if cwe in BY_CWE:
            raise ValueError(f"CWE-{cwe} has two guidance texts")
        BY_CWE[cwe] = guidance


# ---------------------------------------------------------------- injection

_define(
    {89, 564},
    summary="User input is joined or formatted into an SQL query. Specially crafted input can then change "
            "what the query does, instead of being treated as plain data.",
    impact="An attacker can read, change or delete data in the database, such as other users' records, "
           "password hashes or payment details. SQL injection can also bypass login checks and, with some "
           "database settings, read files or run commands on the database server.",
    short="Database data can be read, changed or deleted",
    fix=[
        "Use parameterized queries (prepared statements) or the ORM's query methods, and pass user input "
        "only as bound parameters.",
        "Never build SQL with string concatenation, string formatting or template strings that contain "
        "user input.",
        "If a table name, column name or sort order must come from the user, map it to a fixed allow-list "
        "of values.",
        "Connect to the database with an account that has only the permissions the application needs.",
    ],
)
_define(
    {943},
    summary="User input is used in a database query, for example for MongoDB, Elasticsearch or Salesforce "
            "SOQL, without checking or escaping it. The input can then change the logic of the query, for "
            "example by adding operators such as $ne.",
    impact="An attacker can bypass login checks, read or change records they should not have access to, or "
           "overload the database with expensive queries.",
    short="Records can be read or changed; logins bypassed",
    fix=[
        "Check the type of every input value before using it in a query, for example require a plain "
        "string rather than an object.",
        "Use the driver's query builders or bind variables, and escape special characters where binding is "
        "not possible.",
        "Turn off server-side JavaScript in the database (such as MongoDB $where) if the application does "
        "not need it.",
    ],
)
_define(
    {79, 80, 83},
    summary="Data that users can control is written into a web page without being encoded for the place "
            "where it appears (HTML, an attribute, JavaScript or a URL). The browser can then run it as code.",
    impact="An attacker can run JavaScript in other users' browsers on this site. The script can steal "
           "session tokens, perform actions as the victim, change what the page shows (for example a fake "
           "login form) or send users to a malicious site.",
    short="Attacker scripts run in other users' browsers",
    fix=[
        "Let the template engine encode output (keep auto-escaping on), and avoid features that insert raw "
        "HTML, such as innerHTML, dangerouslySetInnerHTML, v-html, |safe, mark_safe or Html.Raw.",
        "Encode each value for the place where it is used: HTML text, an HTML attribute, JavaScript or a URL.",
        "If users must be able to submit HTML, clean it with a proven sanitizer library such as DOMPurify.",
        "Add a Content-Security-Policy header to limit the damage if a flaw is missed.",
    ],
)
_define(
    {116},
    summary="Output is escaped incompletely or in a way that does not fit where it is used, for example only "
            "the first occurrence of a character is replaced, or HTML escaping is used for a value placed in "
            "JavaScript.",
    impact="Escaping that can be bypassed usually leads to cross-site scripting or other injection attacks.",
    short="Escaping can be bypassed, leading to injection",
    fix=[
        "Use the encoding functions of your framework or a well-tested library instead of hand-written "
        "replace() calls.",
        "Encode for the exact place where the value is used, such as HTML, an attribute, JavaScript, a URL, "
        "SQL or a shell command.",
        "When replacing characters, replace every occurrence, for example with a regular expression that "
        "has the g flag.",
    ],
)
_define(
    {77, 78, 88, 155},
    summary="User input is used to build an operating-system command, often run through a shell. "
            "Characters such as ;, | and && then let an attacker add commands of their own.",
    impact="An attacker can run any command on the server with the application's permissions. This usually "
           "means a full compromise: reading and changing files and data, installing malware and attacking "
           "other systems on the network.",
    short="Attacker commands run on the server",
    fix=[
        "Avoid running commands where a library function can do the same job.",
        "If a program must be run, pass the arguments as a list and do not use a shell (for example "
        "subprocess.run([...]) without shell=True in Python, or execFile instead of exec in Node.js).",
        "Check user input against a strict allow-list before using it as an argument, and put -- before it "
        "so it cannot be read as an option.",
    ],
)
_define(
    {94, 95},
    summary="Text that can come from users or other untrusted sources is run as code, for example with eval, "
            "exec, Function(), an expression evaluator or by piping a download into a shell.",
    impact="An attacker can run their own code inside the application. This usually leads to a full "
           "compromise of the server and its data.",
    short="Attacker code runs inside the application",
    fix=[
        "Remove eval-style calls. Parse data with safe parsers instead, such as JSON.parse or Python's "
        "ast.literal_eval.",
        "If users choose an operation, map their input to a fixed set of allowed functions.",
        "Download scripts and tools only from trusted sources, check their checksums, and do not pipe them "
        "straight into a shell.",
    ],
)
_define(
    {96, 917, 1336},
    summary="User input becomes part of a template or expression that the server renders, for example "
            "through render_template_string or an expression language, so template syntax in the input is "
            "executed.",
    impact="An attacker can usually read data from the server and, with most template engines, run code on "
           "it (server-side template injection).",
    short="Template code runs on the server",
    fix=[
        "Keep templates fixed and pass user input to them only as variables.",
        "Never build template or expression strings from user input.",
        "If users must write templates, use a sandboxed or logic-less template engine.",
    ],
)
_define(
    {90, 643, 652},
    summary="User input is used to build an LDAP, XPath or XQuery query without escaping special characters.",
    impact="An attacker can change the query to bypass login checks or read directory or XML data they "
           "should not see.",
    short="Queries changed to bypass checks or read data",
    fix=[
        "Use parameterized query APIs where available, or escape special characters with the library's "
        "encoding function.",
        "Check input against an allow-list of expected characters.",
    ],
)
_define(
    {93, 113, 644},
    summary="User input that contains line breaks is written into HTTP headers, logs or another line-based "
            "format.",
    impact="Attackers can add their own headers or log lines, or split the response, which can lead to cache "
           "poisoning, cross-site scripting, session fixation or misleading logs.",
    short="Headers or log lines can be injected",
    fix=[
        "Remove or reject \\r and \\n characters in values used in headers and logs.",
        "Use the framework's header functions, which usually reject line breaks.",
    ],
)
_define(
    {134},
    summary="A format string, for example in printf or util.format, contains user input.",
    impact="In C and C++, this can let attackers read or write memory and run code. In other languages it "
           "usually leads to wrong or misleading output, or leaks information.",
    short="Memory access (C/C++) or misleading output",
    fix=[
        "Always use a fixed format string and pass user input as an argument, for example "
        "printf(\"%s\", input).",
    ],
)
_define(
    {470},
    summary="User input selects which class, method or function the application loads or calls.",
    impact="Attackers may call functions that were never meant to be reachable, which can bypass checks or "
           "lead to running code.",
    short="Unintended functions can be called",
    fix=[
        "Map the user's choice to a fixed allow-list of classes or functions.",
        "Never pass user input directly to reflection, dynamic import or object-creation functions.",
    ],
)
_define(
    {1236},
    summary="User input is written to CSV or spreadsheet files without neutralizing values that start with "
            "=, +, - or @, which spreadsheet programs run as formulas.",
    impact="When someone opens the file in Excel or a similar program, a malicious formula can show false "
           "data or send data to an outside site. With some settings, it can even run commands on that "
           "person's computer.",
    short="Formulas run when the file is opened",
    fix=[
        "Put a single quote (') in front of cell values that start with =, +, -, @, a tab or a carriage "
        "return, or use a library that does this (for example defusedcsv in Python).",
    ],
)

# ---------------------------------------------------------------- files, deserialization, XML

_define(
    {22, 23, 36, 73},
    summary="A file path is built from user input. Sequences such as ../ or an absolute path then let the "
            "user reach files outside the intended folder.",
    impact="An attacker can read sensitive files such as configuration files, source code or keys. Where "
           "the application writes files, the attacker can also overwrite files, which can lead to taking "
           "over the server.",
    short="Files outside the allowed folder can be read or written",
    fix=[
        "Do not put user input in file paths. Store files under generated names and map the user's choice "
        "to them.",
        "If a path must be built from input, normalize it and check that the result is still inside the "
        "intended folder.",
        "Run the application with access only to the folders it needs.",
    ],
)
_define(
    {98},
    summary="A file name that users can influence is passed to include or require (PHP) or a similar "
            "function that loads a file and runs it as code.",
    impact="An attacker can make the application run code from a file they control, or read local files. "
           "Depending on the server settings, this can lead to a full takeover of the server.",
    short="Attacker-chosen files run as code",
    fix=[
        "Never pass user input to include, require or similar functions.",
        "Map the user's choice to a fixed allow-list of files.",
        "Keep allow_url_include turned off in php.ini.",
    ],
)
_define(
    {434},
    summary="Uploaded files are accepted without enough checks on their type, size, name or storage location.",
    impact="Attackers can upload scripts that the server runs (for example a PHP web shell), HTML files that "
           "run scripts in other users' browsers, or very large files that fill the disk.",
    short="Uploaded files can run code or attack users",
    fix=[
        "Allow only the file types you need and check the content, not just the extension.",
        "Store uploads outside the web root under generated names, and serve them with a safe Content-Type "
        "and Content-Disposition: attachment.",
        "Limit the file size and never run uploaded files.",
    ],
)
_define(
    {377, 379},
    summary="Temporary files are created with fixed or predictable names, or in shared folders without safe "
            "permissions.",
    impact="Other users or processes on the same machine can read the files, or replace them (for example "
           "with a symbolic link) to make the application overwrite other files.",
    short="Temporary files can be read or hijacked",
    fix=[
        "Create temporary files with secure functions, such as tempfile.mkstemp or "
        "tempfile.NamedTemporaryFile in Python, or Files.createTempFile in Java.",
        "Do not use fixed paths such as /tmp/app.log for temporary data.",
    ],
)
_define(
    {502},
    summary="Data that may come from users is turned back into objects with a native serializer, such as "
            "pickle (Python), ObjectInputStream (Java), unserialize (PHP), BinaryFormatter (.NET) or an "
            "unsafe YAML loader.",
    impact="Specially crafted data can create unexpected objects while it is loaded. With most native "
           "serializers this lets an attacker run code on the server.",
    short="Crafted data runs code on the server",
    fix=[
        "Use a data-only format such as JSON, and validate the data after parsing it.",
        "Use safe loaders, for example yaml.safe_load instead of yaml.load.",
        "If native serialization cannot be avoided, sign the data and check the signature before loading "
        "it, and limit which classes can be created.",
    ],
)
_define(
    {611, 776, 827},
    summary="XML is parsed with settings that process document type definitions (DTDs) and external entities.",
    impact="A crafted XML document can make the server read local files, send requests to internal systems, "
           "or use so much memory and CPU (for example the \"billion laughs\" attack) that the service stops.",
    short="Server files read; service overloaded",
    fix=[
        "Turn off DTD processing and external entity resolution in the XML parser.",
        "In Python, use defusedxml. In Java, set the parser feature "
        "http://apache.org/xml/features/disallow-doctype-decl to true.",
        "Prefer JSON or another simpler data format where possible.",
    ],
)

# ---------------------------------------------------------------- requests and browsers

_define(
    {918, 441},
    summary="The server sends a request to a URL or host that users can control.",
    impact="An attacker can make the server reach systems that are not exposed to the internet, such as admin "
           "interfaces, internal APIs or cloud metadata services that hand out access keys. This can lead to "
           "data theft or the takeover of cloud resources.",
    short="Server can be used to reach internal systems",
    fix=[
        "Allow only the hosts and URL schemes the feature needs, and reject everything else.",
        "After resolving the host name, block private, loopback and link-local addresses, including the "
        "cloud metadata address 169.254.169.254.",
        "Do not follow redirects automatically, and do not return raw responses to the user.",
    ],
)
_define(
    {601},
    summary="The application redirects users to a URL taken from the request without checking where it points.",
    impact="Attackers can send links that start on your trusted domain but lead to a phishing or malware "
           "site. Open redirects can also help bypass other protections, such as OAuth redirect checks.",
    short="Trusted links lead users to malicious sites",
    fix=[
        "Redirect only to relative paths inside the application, or to an allow-list of trusted domains.",
        "Instead of passing a full URL, pass an ID that maps to a known address.",
    ],
)
_define(
    {352},
    summary="A request that changes data, such as submitting a form, is not protected by an anti-CSRF token "
            "or a similar check, so another website can trigger it.",
    impact="If a logged-in user visits a malicious page, that page can make the user's browser perform "
           "actions in this application, such as changing their email address or password, or making a "
           "payment.",
    short="Actions performed on behalf of logged-in users",
    fix=[
        "Turn on the framework's CSRF protection, which adds a secret token to each form and checks it.",
        "Set the SameSite attribute (Lax or Strict) on session cookies.",
        "Do not change data in GET requests.",
    ],
)
_define(
    {346},
    summary="The application does not properly check where requests, messages or resources come from, for "
            "example a CORS policy that trusts any website, a missing Strict-Transport-Security header, or "
            "scripts from other domains loaded without an integrity check.",
    impact="Attackers can make the application or the user's browser trust requests or content that they "
           "control. Depending on the case, this can expose users' data, downgrade connections to plain HTTP "
           "or run the attacker's code in users' browsers.",
    short="Content or requests from attackers are trusted",
    fix=[
        "Allow only specific, trusted origins in CORS policies, and check event.origin in postMessage "
        "handlers.",
        "Send the Strict-Transport-Security header on all HTTPS responses.",
        "Add Subresource Integrity (an integrity=\"sha384-...\" attribute) to scripts and stylesheets loaded "
        "from other domains.",
    ],
)
_define(
    {183, 942},
    summary="The application does not properly restrict which websites it trusts, for example a CORS policy "
            "that allows any origin or simply copies the request's Origin header.",
    impact="If the policy also allows credentials, malicious websites can use a logged-in user's browser to "
           "read that user's data from this application.",
    short="Other websites can read users' data",
    fix=[
        "Allow only specific, trusted origins, and do not copy the request's Origin header into the "
        "response without checking it.",
        "Never combine a wildcard or copied origin with Access-Control-Allow-Credentials: true.",
    ],
)
_define(
    {451, 1021},
    summary="Pages can be shown inside frames on other websites, because no X-Frame-Options header or "
            "Content-Security-Policy frame-ancestors rule prevents it.",
    impact="A malicious website can hide your page under misleading content and trick users into clicking "
           "buttons, for example to change settings or confirm a payment.",
    short="Users tricked into clicking hidden buttons",
    fix=[
        "Send the header Content-Security-Policy: frame-ancestors 'self' (or 'none'), or "
        "X-Frame-Options: DENY.",
    ],
)
_define(
    {1321},
    summary="User-controlled keys are used to set properties on JavaScript objects, so special keys such as "
            "__proto__ or constructor can change the prototype shared by all objects.",
    impact="An attacker can change how the whole application behaves, for example to bypass checks or crash "
           "it, and in some cases run code on the server.",
    short="Application-wide behaviour can be changed",
    fix=[
        "Reject or skip the keys __proto__, constructor and prototype when copying or merging user data.",
        "Use Map, or objects created with Object.create(null), for data keyed by user input.",
        "Update libraries with known prototype pollution issues, such as older versions of lodash.",
    ],
)
_define(
    {915},
    summary="Request data is copied directly into a model or object, so users can set fields they should "
            "not control, such as role, isAdmin or price.",
    impact="Attackers can give themselves extra permissions, change protected fields or bypass business rules.",
    short="Users can change protected fields such as roles",
    fix=[
        "Copy only an explicit allow-list of fields from the request into your models.",
        "Use separate input objects (DTOs) or the framework's permitted-parameters feature.",
    ],
)

# ---------------------------------------------------------------- cryptography and randomness

_define(
    {310, 323, 325, 326, 327, 329, 780, 1204, 1240},
    summary="The code uses a cryptographic algorithm, mode or setting that is no longer considered secure, "
            "for example DES, 3DES, RC4, ECB mode, a reused or fixed initialization vector, RSA without OAEP "
            "padding, a key that is too short, an old TLS version, or MD5 and SHA-1 for security purposes.",
    impact="Attackers who get hold of protected data may be able to decrypt it, change it without being "
           "noticed, or forge hashes and signatures. This can expose passwords, personal data, tokens or "
           "payment details.",
    short="Protected data can be decrypted, changed or forged",
    fix=[
        "For encryption, use AES-GCM or ChaCha20-Poly1305 from a well-known library, with a new random "
        "nonce for every message.",
        "For hashes and signatures, use SHA-256 or stronger. For RSA encryption, use OAEP padding.",
        "Use RSA keys of at least 2048 bits or elliptic-curve keys such as P-256, and TLS 1.2 or 1.3.",
        "Store passwords with Argon2id, bcrypt, scrypt or PBKDF2, never with plain hashes.",
    ],
)
_define(
    {328, 759, 760, 916},
    summary="A weak hash function such as MD5 or SHA-1 is used, or passwords are hashed with a fast function "
            "or without a salt.",
    impact="If the hashes protect passwords, attackers who obtain them can recover many passwords quickly. If "
           "they check integrity or signatures, attackers can create different data with the same hash.",
    short="Hashes can be cracked or forged",
    fix=[
        "Store passwords with Argon2id, bcrypt, scrypt or PBKDF2, which add a salt and are slow to "
        "brute-force.",
        "Use SHA-256 or stronger for integrity checks and digital signatures.",
        "If MD5 or SHA-1 is only used for non-security purposes such as cache keys, say so in the code (for "
        "example usedforsecurity=False in Python).",
    ],
)
_define(
    {330, 331, 332, 334, 335, 336, 337, 338, 340, 342},
    summary="Values that must be unpredictable, such as tokens, passwords, keys or IDs, are created with an "
            "ordinary random number generator, for example Math.random or Python's random module, which is "
            "not designed for security.",
    impact="Attackers may predict the generated values and use them to guess password-reset links, session "
           "IDs or keys, and take over accounts.",
    short="Tokens and keys can be predicted",
    fix=[
        "Use a cryptographically secure generator: Python's secrets module, Java SecureRandom, Node.js "
        "crypto.randomBytes or crypto.randomUUID, or .NET RandomNumberGenerator.",
        "Do not seed security-related random values with the time or other guessable data.",
    ],
)
_define(
    {320},
    summary="Data is not encrypted, or is encrypted with a key that you do not manage, such as a "
            "provider-managed key instead of a customer-managed key (CMK).",
    impact="Unencrypted data can be read by anyone who gets access to the storage or its backups. With "
           "provider-managed keys you have less control over who can use the key, and you cannot rotate, "
           "disable or audit it on your own terms.",
    short="Weaker control over encryption keys and data",
    fix=[
        "Turn on encryption at rest with a customer-managed key, for example in AWS KMS, Azure Key Vault or "
        "Google Cloud KMS.",
        "Turn on automatic key rotation, and allow only the services and people that need the key to use it.",
    ],
)
_define(
    {5, 300, 311, 312, 313, 314, 315, 316, 319, 523},
    summary="Sensitive data is sent or stored without encryption, for example over plain HTTP, an unencrypted "
            "database or service connection, or in storage without encryption at rest.",
    impact="Anyone who can watch the network (for example on public Wi-Fi or through a compromised network "
           "device), or who can read the storage or its backups, can see the data, including passwords and "
           "session tokens. Data sent without encryption can also be changed on the way.",
    short="Sensitive data can be read or changed by others",
    fix=[
        "Use HTTPS (TLS 1.2 or later) for every connection, including internal services, and redirect HTTP "
        "to HTTPS.",
        "Turn on encryption at rest for databases, storage buckets, queues and disks.",
        "Send the Strict-Transport-Security header so browsers always use HTTPS.",
    ],
)
_define(
    {295, 296, 297, 322, 599},
    summary="TLS certificate or SSH host-key checks are turned off or weakened, for example with verify=False, "
            "rejectUnauthorized: false, a trust-all certificate manager or an SSH client that accepts any "
            "host key.",
    impact="An attacker on the network can pretend to be the server (a man-in-the-middle attack) and read or "
           "change everything sent over the connection, including passwords and API keys.",
    short="Encrypted connections can be intercepted",
    fix=[
        "Keep certificate and host-key verification turned on in every environment.",
        "For internal or self-signed certificates, add your own certificate authority to the trust store "
        "instead of turning checks off.",
        "For SSH, check host keys against a known_hosts file.",
    ],
)
_define(
    {345, 347},
    summary="Data is trusted without checking that it is genuine, for example a JSON Web Token (JWT) is "
            "decoded without verifying its signature, or a postMessage handler accepts messages from any "
            "website.",
    impact="Attackers can create or change tokens and messages, for example to log in as another user or to "
           "raise their own permissions.",
    short="Forged tokens or messages are accepted",
    fix=[
        "Always verify signatures before trusting the contents of a token or message.",
        "Specify the allowed signing algorithms explicitly and reject the 'none' algorithm.",
        "In postMessage handlers, check event.origin against the expected origin.",
    ],
)

# ---------------------------------------------------------------- secrets, authentication, sessions

_define(
    {259, 260, 321, 538, 540, 798},
    summary="A password, API key, token or private key is written directly in the source code or a "
            "configuration file.",
    impact="Anyone who can read the code, a copy of it or its version history can use the secret to access "
           "the related system, such as a database, cloud account or payment service. Secrets in code are "
           "hard to change and often end up in public places by mistake.",
    short="Leaked credentials give access to other systems",
    fix=[
        "Treat the secret as exposed: revoke it or rotate it with the provider.",
        "Remove it from the code and load it at runtime from an environment variable or a secrets manager.",
        "If the repository is shared, also remove the secret from the version history, for example with "
        "git filter-repo.",
        "Add a secret scanner to pre-commit hooks or CI so new secrets are caught early.",
    ],
)
_define(
    {256, 257, 261, 522, 922},
    summary="Passwords, tokens or session secrets are stored or handled without enough protection, for "
            "example in plain text, with reversible encoding, in browser localStorage or with weak "
            "session-cookie settings.",
    impact="Anyone who can read the storage, backups, logs or network traffic can reuse the credentials to "
           "log in as the user, including on other sites where the same password is used. Tokens in "
           "localStorage can be stolen through any cross-site scripting flaw.",
    short="Stored credentials can be stolen and reused",
    fix=[
        "Store user passwords only as Argon2id, bcrypt, scrypt or PBKDF2 hashes.",
        "Keep session tokens in HttpOnly, Secure cookies rather than in localStorage.",
        "Keep service credentials in a secrets manager, and never write them to logs or put them in URLs.",
    ],
)
_define(
    {287, 288, 289, 290, 306, 307, 521, 620, 640, 1390, 1391, 1392, 1393},
    summary="Authentication is missing, weak or can be bypassed, for example sensitive functions that do not "
            "require a login, no limit on login attempts, weak password rules or default credentials.",
    impact="Attackers can use accounts or functions without valid credentials, or guess passwords by trying "
           "many combinations.",
    short="Accounts or functions used without a valid login",
    fix=[
        "Require authentication for every sensitive function, and check it on the server.",
        "Limit login attempts, require strong passwords and offer multi-factor authentication.",
        "Change or remove default credentials.",
    ],
)
_define(
    {384, 613},
    summary="Sessions or tokens are not managed securely, for example the session ID is not renewed after "
            "login, or sessions and tokens never expire.",
    impact="Attackers who obtain or plant a session ID or token can use the victim's account, and stolen "
           "sessions stay valid for a long time.",
    short="Accounts can be taken over through sessions",
    fix=[
        "Create a new session ID after login and after any change of privileges.",
        "Expire idle and long-lived sessions, check token expiry, and end sessions on logout.",
    ],
)
_define(
    {614, 1004, 1275},
    summary="A cookie, often a session cookie, is set without the Secure, HttpOnly or SameSite attribute.",
    impact="Without Secure, the cookie can be sent over plain HTTP and intercepted. Without HttpOnly, scripts "
           "(for example through cross-site scripting) can read it. Without SameSite, other websites can make "
           "the browser send it with forged requests. A stolen session cookie lets an attacker use the "
           "victim's account.",
    short="Session cookies can be stolen or misused",
    fix=[
        "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session and authentication cookies.",
        "Set these attributes in the framework's session settings so every cookie gets them.",
    ],
)

# ---------------------------------------------------------------- access control and configuration

_define(
    {264, 284, 285, 425, 566, 639, 862, 863},
    summary="Access to data, functions or resources is not restricted properly, for example a missing "
            "authorization check in the code, an ID in the request that users can change, or a cloud "
            "resource that is open to the internet.",
    impact="Unauthorized people may read or change data, use functions meant for administrators, or reach "
           "resources that should be private. Broken access control is the most common serious risk in web "
           "applications (OWASP A01:2025).",
    short="Data or functions available to the wrong people",
    fix=[
        "Check on the server, for every request, that the current user may perform the action on that "
        "specific object.",
        "Deny access by default and use one central authorization mechanism.",
        "Make cloud resources private unless they must be public, and limit network rules to the addresses "
        "that need access.",
    ],
)
_define(
    {250, 266, 267, 269},
    summary="A program, container or service runs with more privileges than it needs, for example as root, "
            "with sudo, in privileged mode or with wildcard permissions.",
    impact="If any part of the application is compromised, the attacker gets the same high privileges. This "
           "makes it easier to take over the host, escape from a container or move on to other systems.",
    short="A compromise gains high privileges",
    fix=[
        "Run applications and containers as a dedicated non-root user, for example with the USER "
        "instruction in a Dockerfile.",
        "Do not use privileged containers or sudo, and drop Linux capabilities that are not needed.",
        "Give cloud roles and database accounts only the permissions they need.",
    ],
)
_define(
    {276, 281, 732},
    summary="Files, folders or cloud resources get wider permissions than needed, for example world-writable "
            "files or access policies that allow any principal (*).",
    impact="Other users, processes or, for cloud resources, anyone on the internet may read or change the "
           "data, or replace files with malicious ones.",
    short="Others can read or change files and resources",
    fix=[
        "Give files and resources only the permissions they need, for example 600 or 640 for private files.",
        "Avoid wildcards (*) in access policies, and review default permissions such as the umask.",
    ],
)
_define(
    {605, 668, 1327},
    summary="A service listens on all network interfaces (0.0.0.0), or a resource is made available more "
            "widely than needed.",
    impact="The service can be reached from other devices on the network or from the internet. That exposes "
           "it to attacks it may not be designed for, for example through debug endpoints or missing "
           "authentication.",
    short="Service reachable by more people than intended",
    fix=[
        "Listen on 127.0.0.1 unless the service must be reachable from other machines.",
        "Put services that must be reachable behind authentication and a firewall or reverse proxy.",
        "Read the listening address from configuration so each environment sets it deliberately.",
    ],
)
_define(
    {11, 215, 489, 1323},
    summary="Debug mode, tracing or detailed error output is turned on in code that may run in production.",
    impact="Debug pages can show source code, settings and secrets to anyone who triggers an error. Some "
           "interactive debuggers, such as the one in Flask (Werkzeug), include a console that can run code "
           "on the server.",
    short="Internal details exposed; debug console may run code",
    fix=[
        "Turn off debug mode and tracing in production, and read the setting from environment-specific "
        "configuration.",
        "Show users a generic error page and write the details only to server logs.",
    ],
)
_define(
    {200, 201, 209, 359, 497, 548, 550, 615},
    summary="The application may reveal information that should stay private, such as stack traces, internal "
            "paths, software versions, directory listings or personal data.",
    impact="Exposed details help attackers plan further attacks, and exposed personal or business data can "
           "lead to privacy breaches and legal consequences.",
    short="Private or internal information is exposed",
    fix=[
        "Return only the data each user needs, and remove internal details from responses.",
        "Turn off directory listings and detailed version banners on web servers.",
        "Show users generic error messages and keep the details in server logs.",
    ],
)

# ---------------------------------------------------------------- logging, errors, resources

_define(
    {117, 532},
    summary="User input is written to logs without removing line breaks, or sensitive data such as "
            "passwords, tokens or personal data is written to logs.",
    impact="Attackers can add fake log entries to hide their activity or mislead an investigation. Secrets in "
           "logs can be read by anyone with access to the logs or the log system.",
    short="Logs can be forged or leak secrets",
    fix=[
        "Remove or encode line breaks (\\r and \\n) in user input before logging it, or use structured "
        "(JSON) logging.",
        "Never log passwords, tokens, keys or full payment card numbers; mask them if they must appear.",
    ],
)
_define(
    {221, 223, 778},
    summary="Security-relevant events or settings are not recorded, for example access logging or auditing "
            "is turned off, or security rules have no description.",
    impact="Attacks and misuse may go unnoticed, and there may not be enough information to investigate an "
           "incident afterwards.",
    short="Attacks may go unnoticed",
    fix=[
        "Turn on access and audit logging for the application and its cloud resources.",
        "Send logs to a central place, keep them long enough, and alert on suspicious activity.",
        "Describe security rules so reviewers can see why each one exists.",
    ],
)
_define(
    {248, 252, 390, 391, 394, 396, 397, 460, 703, 754, 755, 756},
    summary="Errors or unusual conditions are not handled properly, for example exceptions are caught and "
            "ignored, exception handlers are too broad, or return values are not checked.",
    impact="Problems can go unnoticed and leave the application in an unexpected state. Depending on the "
           "code, this can skip security checks, corrupt data or crash the application.",
    short="Failures go unnoticed or skip security checks",
    fix=[
        "Catch specific exceptions and handle or log them; do not silently ignore errors.",
        "Make security checks fail closed, so access is denied when something goes wrong.",
        "Check the return values of functions that can fail.",
    ],
)
_define(
    {400, 407, 674, 770, 774, 1333},
    summary="Input can make the application use excessive CPU, memory or other resources, for example a "
            "regular expression that becomes extremely slow on certain input (ReDoS), unlimited input sizes, "
            "or network requests without a timeout.",
    impact="A single crafted request, or a slow external service, can slow down or stop the application for "
           "all users (denial of service).",
    short="Application can be slowed down or stopped",
    fix=[
        "Avoid regular expressions with nested quantifiers such as (a+)+ on user input, or use a "
        "linear-time engine such as RE2.",
        "Limit the size of request bodies, uploads and other input.",
        "Set timeouts on network calls and limits on expensive operations.",
    ],
)
_define(
    {362, 366, 367},
    summary="Two steps that should happen together can be interrupted, for example a file is checked and then "
            "opened, or a balance is read and then updated.",
    impact="Attackers can use the gap between the steps to bypass checks, for example to use a voucher twice "
           "or to swap a file after it was checked.",
    short="Checks bypassed through timing",
    fix=[
        "Use atomic operations, database transactions or locks for steps that must happen together.",
        "Open a file once and check the opened file, instead of checking the path first.",
    ],
)
_define(
    {20},
    summary="Input is used without checking that it has the expected type, format, length or range.",
    impact="Unexpected input can cause errors or wrong behaviour and, combined with other weaknesses, can "
           "enable attacks such as injection.",
    short="Unexpected input causes errors or enables attacks",
    fix=[
        "Validate input on the server against what you expect (type, format, length and range), and reject "
        "anything else.",
        "Use the validation features of your framework or a schema library rather than hand-written checks.",
    ],
)
_define(
    {119, 120, 121, 122, 125, 242, 415, 416, 676, 787},
    summary="The code uses functions or language features that bypass memory safety, for example gets, "
            "strcpy or strcat in C, unsafe blocks in Rust or Go, or memory that is freed twice or used after "
            "it is freed.",
    impact="Memory errors can crash the program or let attackers read or overwrite memory, which can lead to "
           "them running their own code.",
    short="Memory corruption; possible code execution",
    fix=[
        "Replace unsafe functions with bounded versions such as fgets and snprintf, or with safer libraries.",
        "Keep unsafe code blocks small, document why they are safe, and review them carefully.",
        "Test with compiler warnings turned on, sanitizers such as AddressSanitizer, and fuzzing.",
    ],
)

# ---------------------------------------------------------------- supply chain

_define(
    {353, 494, 829, 830, 1357},
    summary="Code from outside sources is loaded without checking its integrity, for example scripts from a "
            "CDN without Subresource Integrity, GitHub Actions or container images that are not pinned, or "
            "downloads without checksum verification.",
    impact="If the outside source is compromised or changed, malicious code runs in your application, in "
           "your users' browsers or in your build pipeline (a supply-chain attack).",
    short="Compromised outside code could run in your systems",
    fix=[
        "Add Subresource Integrity (an integrity=\"sha384-...\" attribute) to scripts and stylesheets loaded "
        "from other domains.",
        "Pin GitHub Actions to a full commit SHA and container images to a digest.",
        "Check the checksum or signature of downloaded files before using them.",
    ],
)
_define(
    {937, 1035, 1104, 1395},
    summary="The project uses a third-party component that has known vulnerabilities or is no longer "
            "maintained.",
    impact="Attackers can use published details of known vulnerabilities to attack the application. "
           "Components that are no longer maintained will not get fixes for new problems.",
    short="Known, published weaknesses can be exploited",
    fix=[
        "Upgrade the component to a supported version that fixes the issue.",
        "Replace components that are no longer maintained.",
        "Check dependencies regularly, for example with this tool or automatic dependency updates.",
    ],
)
_define(
    {477},
    summary="The code uses a function or API that is deprecated or obsolete.",
    impact="Obsolete functions often have known weaknesses, and they may stop working or be removed in "
           "future versions.",
    short="Known weaknesses; may break in future versions",
    fix=["Replace the function with the modern alternative recommended in its documentation."],
)

# ---------------------------------------------------------------- fallbacks

RISKY_IMPORT = Guidance(
    summary="A module that is often used unsafely is imported, for example pickle, subprocess or an XML "
            "parser. This is a hint to review how the module is used, not a vulnerability by itself.",
    impact="None by itself. The risk depends on how the module is used; related findings, if any, are listed "
           "separately in this report.",
    impact_short="None by itself; review how it is used",
    remediation=(
        "Check each use of the module, especially with data from users or other untrusted sources.",
        "Prefer a safer alternative where one exists, for example json instead of pickle, or defusedxml "
        "instead of the standard XML parsers.",
    ),
)


def _general(summary: str, impact: str, short: str, step: str) -> Guidance:
    return Guidance(summary, impact, short, (SEE_NOTES, step), specific=False)


BY_OWASP = {
    "A01": _general("This issue weakens the controls that decide who may use which data, functions or "
                    "resources.",
                    "Users or outsiders may read or change data, or use functions and resources, that they "
                    "should not have access to.",
                    "Data or functions available to the wrong people",
                    "Check permissions on the server for every request, and deny access by default."),
    "A02": _general("A setting in the code or configuration is less secure than it should be.",
                    "Insecure settings can expose data or functions, or make other attacks easier.",
                    "Insecure settings expose data or functions",
                    "Use secure defaults, and review the configuration of every environment before release."),
    "A03": _general("The project relies on outside components or build steps in a way that could be abused.",
                    "A compromised or vulnerable component can bring malicious or exploitable code into your "
                    "application or build pipeline.",
                    "Outside components could bring in malicious code",
                    "Use maintained components, pin their versions and check their integrity."),
    "A04": _general("Cryptography is missing or used in a way that does not protect the data properly.",
                    "Sensitive data may be read or changed by attackers.",
                    "Sensitive data can be read or changed",
                    "Use current algorithms from a well-known library with secure settings, and encrypt "
                    "sensitive data in transit and at rest."),
    "A05": _general("Untrusted input reaches a command, query or interpreter without being handled safely.",
                    "Attackers may change what the command or query does, which can lead to data theft or "
                    "running code.",
                    "Commands or queries can be changed by attackers",
                    "Keep data separate from code: use parameterized APIs, validate input and encode output."),
    "A06": _general("The design or logic of this code is missing a protection that the situation needs.",
                    "Attackers may misuse the intended functionality in ways the design did not anticipate.",
                    "Features can be misused",
                    "Review the design of this feature for misuse cases and add the missing control."),
    "A07": _general("Identity checks or credential handling are weak.",
                    "Attackers may use accounts without valid credentials or take over existing accounts.",
                    "Accounts can be accessed or taken over",
                    "Use the framework's authentication features, strong credential storage and multi-factor "
                    "authentication."),
    "A08": _general("Code or data is trusted without checking that it is genuine and unchanged.",
                    "Attackers may supply modified code or data that the application then trusts or runs.",
                    "Untrusted code or data is accepted",
                    "Verify signatures or checksums, and do not run or deserialize data from untrusted "
                    "sources."),
    "A09": _general("Security-relevant events are not logged properly, or logs can be misused.",
                    "Attacks may go unnoticed or be hard to investigate.",
                    "Attacks may go unnoticed",
                    "Log security events without sensitive data, protect the logs and alert on suspicious "
                    "activity."),
    "A10": _general("Errors or unusual conditions are not handled safely.",
                    "When something goes wrong, the application may crash, leak details or skip security "
                    "checks.",
                    "Failures can crash the app or skip checks",
                    "Handle errors explicitly, fail safely and log the details on the server."),
}

GENERAL = Guidance(
    summary="",
    impact="The impact depends on how this code is used. Check whether untrusted input can reach it and what "
           "an attacker could gain.",
    impact_short="Depends on how the code is used",
    remediation=(
        SEE_NOTES,
        "If the issue cannot be exploited in your application, mark it as a false positive in the dashboard. "
        "It then moves to Appendix A of the report.",
    ),
    specific=False,
)

_OWASP_CODE = re.compile(r"^(A\d{2}):2025")


def for_issue(title: str, cwes: list[int], owasp_label: str = "") -> Guidance:
    """Pick the texts for a group of findings with the same title."""
    if title == RISKY_IMPORT_TITLE:
        return RISKY_IMPORT
    for cwe in cwes:
        if cwe in BY_CWE:
            return BY_CWE[cwe]
    match = _OWASP_CODE.match(owasp_label or "")
    if match and match.group(1) in BY_OWASP:
        return BY_OWASP[match.group(1)]
    return GENERAL


def remediation_text(cwe: int | None) -> str:
    """The remediation steps as one paragraph (shown as "How to fix" in the dashboard)."""
    guidance = BY_CWE.get(cwe) if cwe else None
    return " ".join(guidance.remediation) if guidance else ""
