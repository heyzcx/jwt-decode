# jwt-decode

Decode a JSON Web Token (JWT) from the command line: prints the header and
payload as JSON, expands `iat` / `nbf` / `exp` to readable UTC timestamps, and
reports whether the token is expired, not yet valid, or still valid.

Zero dependencies — Python 3 standard library only.

> **Decoding is not verification.** This tool does not check the signature.
> Anyone can forge a JWT payload, so never trust a token based on its decoded
> contents alone.

## Usage

```bash
python3 jwt_decode.py <token>
echo <token> | python3 jwt_decode.py
python3 jwt_decode.py --json <token>   # machine-readable output
```

Pasting a full `Authorization` value works too — a leading `Bearer ` is stripped.

## Example

```bash
$ python3 jwt_decode.py eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
Header:
{
  "alg": "HS256",
  "typ": "JWT"
}
Payload:
{
  "sub": "1234567890",
  "name": "John Doe",
  "iat": 1516239022
}
iat: 2018-01-18T01:30:22+00:00
Status: no exp claim (does not expire by itself)
```

Exit code is non-zero if the token cannot be decoded.

## Tests

```bash
python3 -m unittest test_jwt_decode -v
```
