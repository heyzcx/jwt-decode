import base64, json, time, unittest
from jwt_decode import decode_jwt, status

def make_token(header, payload):
    enc = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return f"{enc(header)}.{enc(payload)}.fakesig"

class TestJwtDecode(unittest.TestCase):
    def test_roundtrip(self):
        t = make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "123", "name": "Ada"})
        h, p, s = decode_jwt(t)
        self.assertEqual(h["alg"], "HS256"); self.assertEqual(p["name"], "Ada"); self.assertEqual(s, "fakesig")
    def test_bad_parts(self):
        with self.assertRaises(ValueError): decode_jwt("only.two")
    def test_expired_and_valid(self):
        now = time.time()
        self.assertIn("EXPIRED", status({"exp": now - 60}, now))
        self.assertIn("valid", status({"exp": now + 3600}, now))
        self.assertIn("not yet valid", status({"nbf": now + 60, "exp": now + 3600}, now))
        self.assertIn("no exp", status({}, now))

if __name__ == "__main__":
    unittest.main()
