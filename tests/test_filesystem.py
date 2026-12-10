"""
Unit tests for the DECEPTRA In-Memory Simulated Linux Virtual Filesystem.

Verifies functionality, security boundaries, POSIX path clamping,
UTF-8 byte sizing, and complete isolation from the host filesystem.
"""

import os
import unittest
from app.emulator.filesystem import (
    DirectoryNode,
    FileNode,
    VFSError,
    VFSFileExistsError,
    VFSFileNotFoundError,
    VFSInvalidPathError,
    VFSIsADirectoryError,
    VFSNotADirectoryError,
    VirtualFileSystem,
    create_default_filesystem,
)


class TestVirtualFileSystem(unittest.TestCase):
    """Test suite validating in-memory virtual filesystem behavior."""

    def setUp(self) -> None:
        """Create a fresh default virtual filesystem for each test."""
        self.vfs = create_default_filesystem()

    # --------------------------------------------------------------------------
    # 0. Constructor & Initialization Validation
    # --------------------------------------------------------------------------

    def test_constructor_default_cwd_and_validation(self) -> None:
        """Verify VirtualFileSystem constructor cwd defaults and validation."""
        # 1. Default constructor starts at "/" and pwd() returns "/"
        vfs_default = VirtualFileSystem()
        self.assertEqual(vfs_default.cwd, "/")
        self.assertEqual(vfs_default.pwd(), "/")

        # 2. Invalid or non-existent default_cwd is rejected
        with self.assertRaises(VFSFileNotFoundError):
            VirtualFileSystem(default_cwd="/nonexistent")

        # Non-directory path as default_cwd is rejected
        custom_root_with_file = DirectoryNode(name="")
        custom_root_with_file.add_child(FileNode(name="file.txt"))
        with self.assertRaises(VFSNotADirectoryError):
            VirtualFileSystem(default_cwd="/file.txt", root=custom_root_with_file)

        # 3. Explicitly supplied valid default_cwd works when directory exists
        vfs_explicit_root = VirtualFileSystem(default_cwd="/")
        self.assertEqual(vfs_explicit_root.cwd, "/")
        self.assertEqual(vfs_explicit_root.pwd(), "/")

        custom_root_with_dir = DirectoryNode(name="")
        custom_root_with_dir.add_child(DirectoryNode(name="var"))
        vfs_custom = VirtualFileSystem(default_cwd="/var", root=custom_root_with_dir)
        self.assertEqual(vfs_custom.cwd, "/var")
        self.assertEqual(vfs_custom.pwd(), "/var")

    # --------------------------------------------------------------------------
    # 1. Default Hierarchy & Files
    # --------------------------------------------------------------------------

    def test_default_hierarchy_exists(self) -> None:
        """Verify all required default directories exist and are classified as directories."""
        required_dirs = [
            "/bin",
            "/etc",
            "/home",
            "/home/root",
            "/home/admin",
            "/home/admin/Documents",
            "/home/admin/Downloads",
            "/root",
            "/tmp",
            "/var",
            "/var/log",
            "/var/www",
            "/usr",
            "/usr/bin",
            "/usr/share",
        ]
        for d in required_dirs:
            with self.subTest(directory=d):
                self.assertTrue(self.vfs.exists(d), f"Directory {d} should exist")
                self.assertTrue(self.vfs.is_dir(d), f"{d} should be a directory")
                self.assertFalse(self.vfs.is_file(d), f"{d} should not be a file")

        # Confirm initial working directory is /root
        self.assertEqual(self.vfs.cwd, "/root")

    def test_default_files_content_and_attributes(self) -> None:
        """Verify initial fictional configuration files and contents."""
        required_files = ["/etc/hostname", "/etc/passwd", "/etc/os-release"]
        for f in required_files:
            with self.subTest(file=f):
                self.assertTrue(self.vfs.exists(f))
                self.assertTrue(self.vfs.is_file(f))
                self.assertFalse(self.vfs.is_dir(f))

        hostname = self.vfs.read_file("/etc/hostname")
        self.assertIn("deceptra-srv-01", hostname)

        passwd = self.vfs.read_file("/etc/passwd")
        self.assertIn("root:x:0:0:root:/root:/bin/bash", passwd)
        self.assertIn("admin:x:1000:1000", passwd)

        os_release = self.vfs.read_file("/etc/os-release")
        self.assertIn("Ubuntu", os_release)
        self.assertIn("22.04", os_release)

    # --------------------------------------------------------------------------
    # 2. File and Directory Creation
    # --------------------------------------------------------------------------

    def test_file_creation_and_reading(self) -> None:
        """Verify in-memory file creation and subsequent read-back."""
        path = "/tmp/test_note.txt"
        content = "Security audit log entry: clean.\n"
        self.vfs.write_file(path, content)

        self.assertTrue(self.vfs.exists(path))
        self.assertTrue(self.vfs.is_file(path))
        self.assertEqual(self.vfs.read_file(path), content)

    def test_file_overwrite(self) -> None:
        """Verify overwriting an existing file updates content and timestamp."""
        path = "/tmp/payload.txt"
        self.vfs.write_file(path, "initial")
        stat_initial = self.vfs.stat(path)

        self.vfs.write_file(path, "updated content")
        stat_updated = self.vfs.stat(path)

        self.assertEqual(self.vfs.read_file(path), "updated content")
        self.assertGreaterEqual(stat_updated["modified_at"], stat_initial["modified_at"])

    def test_directory_creation(self) -> None:
        """Verify directory creation with and without parents=True."""
        self.vfs.mkdir("/tmp/audit")
        self.assertTrue(self.vfs.is_dir("/tmp/audit"))

        self.vfs.mkdir("/tmp/deep/nested/dir", parents=True)
        self.assertTrue(self.vfs.is_dir("/tmp/deep/nested/dir"))
        self.assertTrue(self.vfs.is_dir("/tmp/deep/nested"))
        self.assertTrue(self.vfs.is_dir("/tmp/deep"))

    def test_mkdir_missing_parents_raises_error(self) -> None:
        """Verify mkdir without parents=True fails if parent does not exist."""
        with self.assertRaises(VFSFileNotFoundError):
            self.vfs.mkdir("/nonexistent/sub/path", parents=False)

    def test_mkdir_existing_node_raises_error(self) -> None:
        """Verify mkdir raises VFSFileExistsError if target already exists."""
        with self.assertRaises(VFSFileExistsError):
            self.vfs.mkdir("/etc")

        with self.assertRaises(VFSFileExistsError):
            self.vfs.mkdir("/etc/hostname")

    # --------------------------------------------------------------------------
    # 3. Path Resolution & Navigation
    # --------------------------------------------------------------------------

    def test_absolute_and_relative_path_resolution(self) -> None:
        """Verify absolute vs relative path resolution against cwd."""
        self.vfs.cd("/home/admin")
        self.assertEqual(self.vfs.pwd(), "/home/admin")

        # Relative paths
        self.assertEqual(self.vfs.resolve_path("Documents"), "/home/admin/Documents")
        self.assertEqual(self.vfs.resolve_path("./Documents"), "/home/admin/Documents")
        self.assertEqual(self.vfs.resolve_path("../admin/Downloads"), "/home/admin/Downloads")
        self.assertEqual(self.vfs.resolve_path("../root"), "/home/root")

        # Absolute paths
        self.assertEqual(self.vfs.resolve_path("/var/log"), "/var/log")
        self.assertEqual(self.vfs.resolve_path("/"), "/")

    def test_current_directory_navigation(self) -> None:
        """Verify cd behavior including ., .., and nested navigation."""
        self.vfs.cd("/var/log")
        self.assertEqual(self.vfs.pwd(), "/var/log")

        self.vfs.cd(".")
        self.assertEqual(self.vfs.pwd(), "/var/log")

        self.vfs.cd("..")
        self.assertEqual(self.vfs.pwd(), "/var")

        self.vfs.cd("www")
        self.assertEqual(self.vfs.pwd(), "/var/www")

        self.vfs.cd("/home/admin/Documents")
        self.assertEqual(self.vfs.pwd(), "/home/admin/Documents")

    def test_root_traversal_clamping(self) -> None:
        """
        Verify root-clamped POSIX path resolution.
        Traversing parent above '/' must safely clamp to '/' and never escape.
        """
        self.assertEqual(self.vfs.resolve_path("/.."), "/")
        self.assertEqual(self.vfs.resolve_path("/../../../../"), "/")
        self.assertEqual(self.vfs.resolve_path("/../../../../etc/passwd"), "/etc/passwd")

        # Relative traversal from /root beyond root
        self.vfs.cd("/root")
        self.assertEqual(self.vfs.resolve_path("../../../../../bin"), "/bin")

        # cd beyond root clamps to /
        self.vfs.cd("/../../..")
        self.assertEqual(self.vfs.pwd(), "/")

        self.vfs.cd("..")
        self.assertEqual(self.vfs.pwd(), "/")

    # --------------------------------------------------------------------------
    # 4. Listing & Reading
    # --------------------------------------------------------------------------

    def test_directory_listing(self) -> None:
        """Verify alphabetical directory listing for root and subdirectories."""
        root_entries = self.vfs.ls("/")
        expected_root = ["bin", "etc", "home", "root", "tmp", "usr", "var"]
        for entry in expected_root:
            self.assertIn(entry, root_entries)

        etc_entries = self.vfs.ls("/etc")
        self.assertEqual(etc_entries, ["hostname", "os-release", "passwd"])

        # Listing a file returns [filename]
        file_listing = self.vfs.ls("/etc/hostname")
        self.assertEqual(file_listing, ["hostname"])

    # --------------------------------------------------------------------------
    # 5. Type and Invalid Path Error Handling
    # --------------------------------------------------------------------------

    def test_cd_to_file_raises_not_a_directory(self) -> None:
        """Verify attempting to cd into a regular file raises VFSNotADirectoryError."""
        with self.assertRaises(VFSNotADirectoryError):
            self.vfs.cd("/etc/passwd")

    def test_read_directory_raises_is_a_directory(self) -> None:
        """Verify attempting to read a directory as a file raises VFSIsADirectoryError."""
        with self.assertRaises(VFSIsADirectoryError):
            self.vfs.read_file("/etc")

    def test_read_nonexistent_file_raises_not_found(self) -> None:
        """Verify reading a non-existent file raises VFSFileNotFoundError."""
        with self.assertRaises(VFSFileNotFoundError):
            self.vfs.read_file("/etc/shadow")

    def test_cd_nonexistent_dir_raises_not_found(self) -> None:
        """Verify cd to a non-existent path raises VFSFileNotFoundError."""
        with self.assertRaises(VFSFileNotFoundError):
            self.vfs.cd("/opt/phantom")

    def test_invalid_node_names_rejected(self) -> None:
        """Verify rejection of empty names, separators, null bytes, and reserved tokens."""
        with self.assertRaises(VFSInvalidPathError):
            self.vfs.validate_name("")

        with self.assertRaises(VFSInvalidPathError):
            self.vfs.validate_name("bad/name")

        with self.assertRaises(VFSInvalidPathError):
            self.vfs.validate_name("bad\\name")

        with self.assertRaises(VFSInvalidPathError):
            self.vfs.validate_name("bad\0name")

        with self.assertRaises(VFSInvalidPathError):
            self.vfs.validate_name(".")

        with self.assertRaises(VFSInvalidPathError):
            self.vfs.validate_name("..")

    # --------------------------------------------------------------------------
    # 6. Independence of Filesystem Instances
    # --------------------------------------------------------------------------

    def test_independent_filesystem_instances(self) -> None:
        """Verify multiple VirtualFileSystem instances are strictly isolated."""
        vfs1 = create_default_filesystem()
        vfs2 = create_default_filesystem()

        vfs1.write_file("/tmp/instance1.txt", "vfs1 private data")
        vfs1.cd("/var/log")

        # vfs2 should not reflect vfs1's mutations or cwd
        self.assertTrue(vfs1.exists("/tmp/instance1.txt"))
        self.assertFalse(vfs2.exists("/tmp/instance1.txt"))
        self.assertEqual(vfs1.pwd(), "/var/log")
        self.assertEqual(vfs2.pwd(), "/root")

    # --------------------------------------------------------------------------
    # 7. UTF-8 Encoded File Sizing
    # --------------------------------------------------------------------------

    def test_utf8_encoded_file_size(self) -> None:
        """Verify file size reflects UTF-8 byte length, especially with multibyte characters."""
        text = "DECEPTRA 🛡️ 注入防御"
        # Length in characters: 15; UTF-8 byte length: 25
        utf8_bytes = text.encode("utf-8")
        self.vfs.write_file("/tmp/multibyte.txt", text)

        stat_info = self.vfs.stat("/tmp/multibyte.txt")
        self.assertEqual(stat_info["size"], len(utf8_bytes))
        self.assertNotEqual(stat_info["size"], len(text))

    # --------------------------------------------------------------------------
    # 8. Host Filesystem Isolation
    # --------------------------------------------------------------------------

    def test_host_filesystem_isolation(self) -> None:
        """
        Verify that creating, reading, and navigating virtual files does not
        create or modify any files on the host operating system.
        """
        host_files_before = set(os.listdir("."))

        # Perform numerous virtual filesystem mutations
        self.vfs.mkdir("/var/log/suricata", parents=True)
        self.vfs.write_file("/var/log/suricata/eve.json", '{"event_type": "alert"}')
        self.vfs.write_file("/home/admin/secret.txt", "simulated secret")
        _ = self.vfs.read_file("/var/log/suricata/eve.json")
        self.vfs.cd("/var/log/suricata")

        host_files_after = set(os.listdir("."))

        # Assert no host files were created in workspace
        self.assertEqual(host_files_before, host_files_after)
        self.assertFalse(os.path.exists("suricata"))
        self.assertFalse(os.path.exists("var"))
        self.assertFalse(os.path.exists("secret.txt"))


if __name__ == "__main__":
    unittest.main()
