"""Offline tests for the loopback helper and the optional browser-test fixture."""
import hashlib
import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from threading import Thread
from unittest.mock import patch
from backend.service import Registry, Feed, make_server, registration_age, OUT


def record(domain="example.com", days=7):
    date = datetime.now(timezone.utc) - timedelta(days=days, minutes=5)
    return {"objectClassName":"domain", "ldhName":domain.upper(),
            "events":[{"eventAction":"last changed","eventDate":datetime.now(timezone.utc).isoformat()},
                      {"eventAction":"registration","eventDate":date.isoformat()}]}


class Tests(unittest.TestCase):
    def test_age(self):
        now = datetime.now(timezone.utc)
        self.assertEqual(registration_age(record(), "example.com", now), 7)
        self.assertIsNone(registration_age(record(days=-1), "example.com", now))
        self.assertIsNone(registration_age(record(), "other.com", now))
        self.assertIsNone(registration_age(dict(record(),events=[]), "example.com", now))

    def test_cache(self):
        calls = []
        def fetch(url, *_):
            calls.append(url)
            return json.dumps(record()).encode()
        now = [0]
        r = Registry(fetch, lambda:now[0])
        self.assertEqual(r.check("example.com"), {"status":"ok","ageDays":7,"cached":False})
        self.assertTrue(r.check("example.com")["cached"])
        self.assertEqual(calls, ["https://rdap.verisign.com/com/v1/domain/example.com"])
        now[0] += 21601
        self.assertFalse(r.check("example.com")["cached"])

    def test_invalid_domains(self):
        r = Registry(lambda *_:self.fail("network"))
        for value in [None, "notahost", "a.b.com/path", "https://example.com", "127.0.0.1", "a.com?q", "a..com"]:
            with self.assertRaises(ValueError):
                r.check(value)
        self.assertEqual(r.check("a.invalid")["status"], "unsupported")

    def test_timeout_or_unknown(self):
        def timeout(*_):
            raise TimeoutError()
        r = Registry(timeout)
        self.assertEqual(r.check("example.com")["status"], "unavailable")
        self.assertTrue(r.check("example.com")["cached"])
        self.assertEqual(Registry(lambda *_:b'{}').check("example.com")["status"],"unknown")

    def test_regression(self):
        f = Feed(lambda *_:b"bad CSV")
        self.assertIsNone(f.get())
        f.next_check = 0
        with patch("backend.service.compile_index",return_value=({"count":1,"latestMonth":"11511"},b"")):
            self.assertIsNone(f.get())

    def test_loopback_only(self):
        with make_server(0) as httpd:
            httpd.registry = Registry(lambda *_: json.dumps(record()).encode())
            worker = Thread(target=httpd.serve_forever,daemon=True)
            worker.start()
            try:
                def post(origin, data):
                    conn = HTTPConnection("127.0.0.1", httpd.server_port, timeout=3)
                    conn.request("POST","/v1/age",json.dumps(data),{"Origin":origin,
                                 "Content-Type":"application/json","X-ScamSense":"2"})
                    response = conn.getresponse()
                    response.read()
                    conn.close()
                    return response.status
                data = {"domain":"example.com"}
                self.assertEqual(post("https://example.com",data),403)
                extension = "chrome-extension://"+"a"*32
                self.assertEqual(post(extension,dict(data,text="private")),400)
                self.assertEqual(post(extension,data),200)
            finally:
                httpd.shutdown()
                worker.join()


def serve_test_double():
    # No requests leave the machine. The only accepted RDAP input is example.com.
    def fake_registry(url, *_):
        if not url.endswith("/domain/example.com"):
            raise ValueError("Expected a registrable domain only")
        return json.dumps(record()).encode()
    class FakeFeed:
        calls = 0
        def get(self):
            self.calls += 1
            old = (OUT / "165.bin").read_bytes()
            key = hashlib.sha256(b"listed.example.test").digest()[:16]
            payload = b"".join(sorted([old[i:i+16] for i in range(0,len(old),16)] + [key]))
            checksum = hashlib.sha256(payload).hexdigest() if self.calls == 1 else "0"*64
            return {"latestMonth":"11512","indexSHA256":checksum},payload
    with make_server() as server:
        server.registry = Registry(fake_registry)
        server.feed = FakeFeed()
        print("ready", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    if "--serve" in sys.argv:
        serve_test_double()
    else:
        unittest.main()
