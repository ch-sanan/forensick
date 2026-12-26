"""Offline cryptographic checks. Keys and accepted JWT algorithms are user-supplied."""
import hashlib
from pathlib import Path

JWT_ALGORITHMS = ["HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]


def read_small(path, limit=1024*1024):
    with Path(path).open("rb") as f:
        data = f.read(limit+1)
    if len(data) > limit:
        raise ValueError("Key/token file exceeds size limit")
    return data


def verify_jwt(token, key, algorithm, check_claims=False, audience=None, issuer=None):
    if algorithm not in JWT_ALGORITHMS:
        raise ValueError("Select an explicit supported JWT algorithm; 'none' is never accepted")
    try:
        import jwt
    except ImportError:
        return {"signature_valid": None, "status": "dependency-missing", "error": "Install the crypto extra (PyJWT)."}
    options = {"verify_signature": True, "verify_exp": False, "verify_nbf": False, "verify_iat": False,
               "verify_aud": False, "verify_iss": False, "verify_sub": False, "verify_jti": False}
    try:
        payload = jwt.decode(token, key, algorithms=[algorithm], options=options)
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        return {"signature_valid": False, "status": "verification-failed", "error": type(exc).__name__+": "+str(exc)}
    result = {"signature_valid": True, "status": "signature-valid", "algorithm": algorithm,
              "claims_checked": check_claims, "claims_valid": None, "payload": payload,
              "note": "Valid relative to the supplied key; key ownership/trust is not established."}
    if check_claims:
        try:
            jwt.decode(token, key, algorithms=[algorithm], audience=audience, issuer=issuer,
                       options={"verify_aud": audience is not None, "verify_iss": issuer is not None})
            result["claims_valid"] = True
        except jwt.PyJWTError as exc:
            result.update(claims_valid=False, status="signature-valid-claims-invalid", claims_error=str(exc))
    return result


def validate_key(data, password=None):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.exceptions import UnsupportedAlgorithm
    except ImportError:
        return {"valid": None, "status": "dependency-missing", "error": "Install the crypto extra (cryptography)."}
    private = b"PRIVATE KEY" in data
    try:
        if b"OPENSSH PRIVATE KEY" in data:
            key = serialization.load_ssh_private_key(data, password=password)
        elif private:
            key = serialization.load_pem_private_key(data, password=password)
        elif data.startswith((b"ssh-", b"ecdsa-")):
            key = serialization.load_ssh_public_key(data)
        else:
            key = serialization.load_pem_public_key(data)
        public = key.public_key() if private else key
        encoded = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return {"valid": True, "status": "parsed-and-validated", "private": private,
                "key_type": type(key).__name__, "key_size": getattr(key, "key_size", None),
                "public_key_sha256": hashlib.sha256(encoded).hexdigest(),
                "note": "Serialization/backend validation; does not establish ownership, intended use or security strength."}
    except TypeError as exc:
        return {"valid": None, "status": "password-required-or-incompatible", "error": str(exc)}
    except (ValueError, UnsupportedAlgorithm) as exc:
        return {"valid": False, "status": "invalid-unsupported-or-wrong-password", "error": str(exc)[:400]}


def scan_key(ctx, a, data, offset):
    cache_key = ("key", hashlib.sha256(data).hexdigest())
    if cache_key not in ctx.crypto_cache:
        password = read_small(ctx.config.key_password_file, 4096).rstrip(b"\r\n") if ctx.config.key_password_file else None
        ctx.crypto_cache[cache_key] = validate_key(data, password)
    result = ctx.crypto_cache[cache_key]
    if result["status"] == "dependency-missing":
        ctx.warn(result["error"])
    ctx.add(a, "key", "Key validation result", result["status"], "high", "key-validation", offset, result)


def scan_jwt(ctx, a, token, offset):
    if not ctx.config.jwt_key_file:
        return
    cache_key = ("jwt", token)
    if cache_key not in ctx.crypto_cache:
        ctx.crypto_cache[cache_key] = verify_jwt(token, read_small(ctx.config.jwt_key_file), ctx.config.jwt_algorithm,
            ctx.config.jwt_check_claims, ctx.config.jwt_audience, ctx.config.jwt_issuer)
    result = ctx.crypto_cache[cache_key]
    if result["status"] == "dependency-missing":
        ctx.warn(result["error"])
    ctx.add(a, "token", "JWT verification result", result["status"], "high", "jwt-verification", offset, result)
