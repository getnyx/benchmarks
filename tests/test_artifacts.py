"""Offline checks for the release download cache."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nyxbench import artifacts


class ReleaseArtifactTests(unittest.TestCase):
    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.cache = Path(cache.name)
        self.content = b"complete scanner executable"
        self.blob = self.cache / "scanner" / "1.0" / "scanner"
        self.entry = {
            "version": "1.0",
            "source": {
                "type": "github-release",
                "repo": "example/scanner",
                "tag": "v1.0",
                "assets": {
                    artifacts.platform_key(): {
                        "name": self.blob.name,
                        "sha256": hashlib.sha256(self.content).hexdigest(),
                    },
                },
            },
        }
        self.enterContext(patch.object(artifacts.time, "sleep"))

    def obtain(self):
        return artifacts.obtain("scanner", self.entry, "stable", self.cache)

    def test_retries_interrupted_and_truncated_downloads(self):
        responses = iter([TimeoutError("connection stalled"), b"truncated", self.content])

        def download(url, dest, token):
            self.assertFalse(self.blob.exists())
            response = next(responses)
            if isinstance(response, Exception):
                dest.write_bytes(b"interrupted")
                raise response
            dest.write_bytes(response)

        with patch.object(artifacts, "_download", side_effect=download) as mock_download:
            scanner, _ = self.obtain()
        self.assertEqual(mock_download.call_count, 3)
        self.assertEqual(Path(scanner.executable), self.blob)
        self.assertEqual(self.blob.read_bytes(), self.content)
        self.assertEqual(list(self.blob.parent.iterdir()), [self.blob])

    def test_refreshes_a_corrupt_cache_and_reuses_verified_download(self):
        self.blob.parent.mkdir(parents=True)
        self.blob.write_bytes(b"corrupt cached file")

        def download(url, dest, token):
            dest.write_bytes(self.content)

        with patch.object(artifacts, "_download", side_effect=download) as mock_download:
            self.obtain()
            self.obtain()
        mock_download.assert_called_once()
        self.assertEqual(self.blob.read_bytes(), self.content)

    def test_discards_persistently_invalid_download(self):
        def download(url, dest, token):
            dest.write_bytes(b"invalid")

        with patch.object(artifacts, "_download", side_effect=download) as mock_download:
            with self.assertRaisesRegex(artifacts.ArtifactError, "failed after 3 attempts: checksum mismatch"):
                self.obtain()
        self.assertEqual(mock_download.call_count, 3)
        self.assertEqual(list(self.blob.parent.iterdir()), [])
