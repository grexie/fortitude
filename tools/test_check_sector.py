import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_sector import CHUNK, inspect_file


class Scrub(unittest.TestCase):
    def test_complete_tail_mutation_sparse_truncation_and_link(self):
        data = b"x"*(CHUNK+32)
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"replica"
            def verify(p=path):
                return inspect_file(p, digest, 1024, size=len(data))
            path.write_bytes(data)
            report = verify()
            self.assertEqual(report["verified_bytes"],len(data))
            self.assertEqual(report["independent_hours"],0)
            with self.assertRaises(ValueError):
                inspect_file(path,digest)
            link = Path(temp)/"alias"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                verify(link)
            for content in (data[:-1], data[:-1]+b"y", data+b"z"):
                path.write_bytes(content)
                with self.assertRaises(ValueError):
                    verify()
            with path.open("wb") as f:
                f.truncate(len(data))
            with self.assertRaises(ValueError):
                verify()
            path.write_bytes(data)
            other=Path(temp)/"other"
            other.write_bytes(data)
            with patch("check_sector.time.sleep", side_effect=lambda _: other.exists() and other.replace(path)):
                with self.assertRaisesRegex(ValueError,"changed"):
                    inspect_file(path,digest,1,size=len(data))
