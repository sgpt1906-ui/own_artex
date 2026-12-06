"""Untrusted transport frames must have one finite interpretation."""
import unittest
from guest_protocol import decode

class StrictGuestFrame(unittest.TestCase):
    def test_regular_observation(self):
        self.assertEqual(decode(b'{"ok":true,"result":{"x":2}}'),{'ok':True,'result':{'x':2}})
    def test_duplicate_fields_at_any_depth_rejected(self):
        for raw in (b'{"ok":false,"ok":true}',b'{"result":{"id":1,"id":2}}'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):decode(raw)
    def test_nonfinite_invalid_and_overdeep_rejected(self):
        for raw in (b'{"x":NaN}',b'{"x":Infinity}',b'{"x":-Infinity}',b'\xff',b'{}junk',b'['*2000+b']'*2000):
            with self.subTest(raw=raw[:20]),self.assertRaises(ValueError):decode(raw)
    def test_explicit_depth_budget_is_version_independent(self):
        self.assertIsInstance(decode(b'['*64+b']'*64),list)
        with self.assertRaises(ValueError):decode(b'['*65+b']'*65)
        import json
        value={'quoted':'['*2000+'\\"'+']'*2000}
        self.assertEqual(decode(json.dumps(value)),value)
    def test_capacity_and_type(self):
        for raw in (b' '*9,' '*9,{},None):
            with self.subTest(kind=type(raw)),self.assertRaises(ValueError):decode(raw,8)

if __name__=='__main__':unittest.main()
