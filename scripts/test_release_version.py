"""Isolated synthetic package fixtures; never run or publish a real server."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import build_loose
import product_version
import release


class ReleaseVersionTests(unittest.TestCase):
    def test_semver_policy(self):
        self.assertEqual(product_version.product_version(), release.release_version())
        for invalid in ("v1.2.3"," 1.2.3","1.2.3.4","01.2.3","1.2.3-alpha.01","1.2.3-","1.2.3+foo..bar"):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                product_version.parse(invalid)
        for raw,channel in (("1.2.3+001","stable"),("1.2.3-alpha.10+sha.a","alpha"),("1.2.3-beta.1","beta"),("1.2.3-rc.1","rc")):
            self.assertEqual(product_version.channel(raw),channel)
        for bad in ("1.2.3-foo","1.2.3-alpha.0","1.2.3-alpha","1.2.3-alpha.1.more"):
            with self.assertRaises(ValueError):
                product_version.channel(bad)

    def test_exact_archive_and_immutable_publishing(self):
        with tempfile.TemporaryDirectory(prefix="hufu-release-test-") as temp:
            base=Path(temp); folder=base/"windows"
            (folder/"runtime").mkdir(parents=True)
            for name in ("hufud-desktop.exe","hufu.exe","runtime/hufu-cli-core.dll","runtime/hufu-desktop-core.dll","runtime/hufu-updater.exe"):
                (folder/name).write_bytes(("fake fixture "+name).encode())
            build_loose.layout(folder,"windows","amd64","windows",dll=True)
            manifest=json.loads((folder/"version.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["dataVersion"],product_version.data_version())
            self.assertEqual(manifest["minLauncherVersion"],product_version.launcher_version())
            for stable in ("hufu.exe","hufud-desktop.exe","runtime/hufu-updater.exe","config/hufu.env.example"):
                self.assertIn(stable,manifest["files"])
                self.assertNotIn(stable,manifest["replace"])
            path=release.package("windows-desktop-amd64",base/"release",base,"windows")
            self.assertEqual(path.name,f"hufu-{product_version.product_version()}-windows-desktop-amd64.zip")
            prefix=path.stem+"/"
            with zipfile.ZipFile(path) as z:
                self.assertEqual(set(z.namelist()),{prefix+"version.json"}|{prefix+n for n in manifest["files"]})
                for name,digest in manifest["files"].items():
                    self.assertEqual(hashlib.sha256(z.read(prefix+name)).hexdigest(),digest)
            self.assertEqual(release.package("windows-desktop-amd64",base/"release",base,"windows"),path)
            digest_before=hashlib.sha256(path.read_bytes()).hexdigest()
            (folder/"runtime/hufu-cli-core.dll").write_bytes(b"changed fixture")
            with self.assertRaisesRegex(ValueError,"digests differ"):
                release.package("windows-desktop-amd64",base/"release",base,"windows")
            manifest["files"]["runtime/hufu-cli-core.dll"]=hashlib.sha256(b"changed fixture").hexdigest()
            (folder/"version.json").write_text(json.dumps(manifest),encoding="utf-8")
            with self.assertRaisesRegex(ValueError,"refusing to replace"):
                release.package("windows-desktop-amd64",base/"release",base,"windows")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),digest_before)


if __name__=="__main__":
    unittest.main()
