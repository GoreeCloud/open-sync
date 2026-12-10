import json
import unittest
from enqueue_broker import decode, MAX_FRAME

def payload():
    return {"op":"enqueue","mutation":dict(id="one",record="r",base=0,schema=1,op="put",payload="01")}

class BrokerParsingTests(unittest.TestCase):
    def test_valid_enqueue(self):
        value=payload()
        self.assertEqual(decode(json.dumps(value).encode()),value["mutation"])

    def test_forbidden_fields_and_operations(self):
        for extra in ({"op":"acknowledge"},{"scope":["foreign"]},{"epoch":2},{"path":"/synthetic"}):
            with self.subTest(extra=extra):
                with self.assertRaises(ValueError):decode(json.dumps(payload()|extra).encode())

    def test_duplicate_and_malformed_json(self):
        for body in (b'{"op":"enqueue","op":"enqueue"}',b'\xff',b'{}',b'[]',b'{'):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):decode(body)

    def test_frame_and_payload_bound(self):
        for body in (b"",b"x"*(MAX_FRAME+1),json.dumps(payload()|{"mutation":payload()["mutation"]|{"payload":"bad"}}).encode()):
            with self.assertRaises(ValueError):decode(body)
