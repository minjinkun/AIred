from importlib.util import module_from_spec, spec_from_file_location
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).parents[1] / "scripts" / "install-release-tools.py"
SPEC = spec_from_file_location("install_release_tools", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
INSTALLER = module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALLER)


class ReleaseToolInstallerTest(unittest.TestCase):
    def test_extracts_only_named_zip_and_tar_members(self) -> None:
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w") as bundle:
            bundle.writestr("tool", b"zip-binary")
            bundle.writestr("ignored", b"ignored")
        self.assertEqual(
            INSTALLER.extract_member(zip_buffer.getvalue(), "zip", "tool"),
            b"zip-binary",
        )

        tar_buffer = io.BytesIO()
        with tarfile.open(fileobj=tar_buffer, mode="w:gz") as bundle:
            metadata = tarfile.TarInfo("tool")
            metadata.size = len(b"tar-binary")
            bundle.addfile(metadata, io.BytesIO(b"tar-binary"))
        self.assertEqual(
            INSTALLER.extract_member(tar_buffer.getvalue(), "tar.gz", "tool"),
            b"tar-binary",
        )

    def test_atomic_install_creates_executable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "bin" / "tool"
            INSTALLER.atomic_install(destination, b"binary")
            self.assertEqual(destination.read_bytes(), b"binary")
            self.assertEqual(os.stat(destination).st_mode & 0o777, 0o755)


if __name__ == "__main__":
    unittest.main()
