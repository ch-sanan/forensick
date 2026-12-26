"""Identify hash formats using visible markers only."""
import re


def identify(value):
    patterns = [(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt"),
                (r"\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[^$]+\$[^$]+", "argon2"),
                (r"pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]+", "django-pbkdf2-sha256"),
                (r"\$6\$(?:rounds=\d+\$)?[^$]{1,16}\$[./A-Za-z0-9]{86}", "sha512-crypt"),
                (r"\$5\$(?:rounds=\d+\$)?[^$]{1,16}\$[./A-Za-z0-9]{43}", "sha256-crypt"),
                (r"\$1\$[^$]{1,8}\$[./A-Za-z0-9]{22}", "md5-crypt"),
                (r"\$apr1\$[^$]{1,8}\$[./A-Za-z0-9]{22}", "apr1"),
                (r"\{SSHA\}[A-Za-z0-9+/=]+", "ldap-ssha")]
    for pattern, name in patterns:
        if re.fullmatch(pattern, value):
            return {"formats": [name], "confidence": "high", "basis": "structured format marker; not a proof of origin"}
    if re.fullmatch(r"[A-Fa-f0-9]+", value):
        guesses = {32:["md5", "ntlm", "other-128-bit"], 40:["sha1", "other-160-bit"],
                   64:["sha256", "other-256-bit"], 128:["sha512", "other-512-bit"]}.get(len(value), [])
        if guesses:
            return {"formats": guesses, "confidence": "low", "basis": "length/hex only; select the algorithm using challenge context"}
    return {"formats": [], "confidence": "unknown", "basis": "unrecognized encoding"}
