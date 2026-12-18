"""Tests for lib.download (HTTPS-only, size-capped, atomic) and lib.manifest, with a fake session."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from . import sources
from .download import MAX_REDIRECTS, USER_AGENT, DownloadError, download, sha256_file
from .manifest import load_manifest, record_raw_file, save_manifest


class FakeResponse:
    def __init__(self, status=200, headers=None, chunks=(b"data",)):
        self.status_code = status
        self.headers = headers or {}
        self._chunks = chunks
        self.closed = False

    @property
    def is_redirect(self):
        return self.status_code in (301, 302, 303, 307, 308) and "Location" in self.headers

    def iter_content(self, _size):
        yield from self._chunks

    def close(self):
        self.closed = True


class FakeSession:
    """Returns the queued responses in order and records every request."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []

    def get(self, url, **kwargs):
        self.requests.append((url, kwargs))
        return self.responses.pop(0)


class DownloadTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.target = Path(self._tmp.name) / "raw" / "file.csv"

    def tearDown(self):
        self._tmp.cleanup()

    def assertNothingWritten(self):
        self.assertFalse(self.target.exists())
        self.assertFalse(self.target.with_name("file.csv.part").exists())

    def test_success_is_atomic_and_identifies_the_client(self):
        response = FakeResponse(headers={"Content-Length": "6"}, chunks=(b"abc", b"def"))
        session = FakeSession(response)
        self.assertEqual(download("https://data.example/file.csv", self.target, session=session), 6)
        self.assertEqual(self.target.read_bytes(), b"abcdef")
        self.assertEqual(sorted(p.name for p in self.target.parent.iterdir()), ["file.csv"])
        url, kwargs = session.requests[0]
        self.assertEqual(url, "https://data.example/file.csv")
        self.assertEqual(kwargs["headers"], {"User-Agent": USER_AGENT})
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])
        self.assertIsNotNone(kwargs["timeout"])
        self.assertTrue(response.closed)

    def test_plain_http_is_refused_before_any_request(self):
        session = FakeSession()
        with self.assertRaises(DownloadError):
            download("http://data.example/file.csv", self.target, session=session)
        self.assertEqual(session.requests, [])

    def test_every_redirect_hop_must_be_https(self):
        session = FakeSession(FakeResponse(302, {"Location": "http://mirror.example/file.csv"}))
        with self.assertRaises(DownloadError):
            download("https://data.example/file.csv", self.target, session=session)
        self.assertEqual(len(session.requests), 1)
        self.assertNothingWritten()

    def test_relative_redirects_are_followed(self):
        session = FakeSession(FakeResponse(301, {"Location": "/v2/file.csv"}), FakeResponse())
        download("https://data.example/file.csv", self.target, session=session)
        self.assertEqual(session.requests[1][0], "https://data.example/v2/file.csv")

    def test_redirect_loops_stop(self):
        loop = [FakeResponse(302, {"Location": "https://data.example/again"}) for _ in range(MAX_REDIRECTS + 1)]
        session = FakeSession(*loop)
        with self.assertRaisesRegex(DownloadError, "redirects"):
            download("https://data.example/file.csv", self.target, session=session)
        self.assertEqual(len(session.requests), MAX_REDIRECTS + 1)

    def test_errors_leave_no_file(self):
        cases = [
            FakeResponse(404),
            FakeResponse(headers={"Content-Length": "999"}),
            FakeResponse(chunks=(b"x" * 60, b"x" * 60)),
            FakeResponse(chunks=()),
        ]
        for response in cases:
            with self.assertRaises(DownloadError):
                download("https://data.example/file.csv", self.target, session=FakeSession(response), max_bytes=100)
            self.assertNothingWritten()

    def test_failed_download_keeps_the_previous_file(self):
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(b"previous")
        with self.assertRaises(DownloadError):
            download("https://data.example/file.csv", self.target, session=FakeSession(FakeResponse(chunks=())))
        self.assertEqual(self.target.read_bytes(), b"previous")


class ManifestTest(unittest.TestCase):
    def test_record_and_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "feed.txt"
            raw.write_bytes(b"https://a.example/\n")
            manifest_path = Path(tmp) / "MANIFEST.json"
            manifest = load_manifest(manifest_path)
            self.assertEqual(manifest["sources"], {})
            entry = record_raw_file(manifest, sources.SOURCES["openphish"], raw, "2026-12-18")
            self.assertEqual(entry["sha256"], hashlib.sha256(b"https://a.example/\n").hexdigest())
            self.assertEqual(entry["sha256"], sha256_file(raw))
            self.assertEqual((entry["bytes"], entry["retrieved"]), (19, "2026-12-18"))
            self.assertEqual(entry["rawFile"], "raw/" + sources.SOURCES["openphish"].raw_file)
            save_manifest(manifest_path, manifest)
            self.assertEqual(load_manifest(manifest_path), manifest)


if __name__ == "__main__":
    unittest.main()
