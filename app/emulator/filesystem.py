"""
In-Memory Simulated Linux Virtual Filesystem (VFS) for DECEPTRA.

CRITICAL SECURITY PRINCIPLES:
1. Zero Host Access: All filesystem operations, paths, nodes, and metadata
   are maintained entirely in volatile memory.
2. No Host Execution: Under no circumstances are commands or user inputs
   passed to real operating system shells or host filesystems.
3. Root Traversal Clamping: Path resolution strictly clamps at '/' mimicking
   POSIX semantics so paths cannot escape the virtual environment.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional


# ==============================================================================
# Exceptions
# ==============================================================================

class VFSError(Exception):
    """Base exception for all Virtual Filesystem errors."""
    pass


class VFSFileNotFoundError(VFSError):
    """Raised when a requested virtual file or directory does not exist."""
    pass


class VFSNotADirectoryError(VFSError):
    """Raised when a directory operation is attempted on a non-directory node."""
    pass


class VFSIsADirectoryError(VFSError):
    """Raised when a file operation is attempted on a directory node."""
    pass


class VFSInvalidPathError(VFSError):
    """Raised when a path or node name violates naming or safety rules."""
    pass


class VFSFileExistsError(VFSError):
    """Raised when attempting to create a node that already exists."""
    pass


class VFSPermissionError(VFSError):
    """Raised when an operation is disallowed due to simulated permissions."""
    pass


# ==============================================================================
# Filesystem Nodes
# ==============================================================================

@dataclass
class FSNode:
    """Base class for in-memory virtual filesystem nodes."""
    name: str
    owner: str = "root"
    group: str = "root"
    mode: int = 0o755
    created_at: float = field(default_factory=time.time)
    modified_at: float = field(default_factory=time.time)

    def is_dir(self) -> bool:
        """Return True if this node is a directory."""
        return False

    def is_file(self) -> bool:
        """Return True if this node is a regular file."""
        return False

    @property
    def size(self) -> int:
        """Return the simulated size in bytes."""
        return 0


@dataclass
class FileNode(FSNode):
    """Regular file node containing in-memory text content."""
    content: str = ""
    mode: int = 0o644

    def is_file(self) -> bool:
        return True

    @property
    def size(self) -> int:
        """Return file size as UTF-8 encoded byte length."""
        return len(self.content.encode("utf-8"))

    def read(self) -> str:
        """Read text content."""
        return self.content

    def write(self, new_content: str) -> None:
        """Overwrite text content and update modification timestamp."""
        self.content = new_content
        self.modified_at = time.time()


@dataclass
class DirectoryNode(FSNode):
    """Directory node holding child nodes in an in-memory dictionary."""
    children: dict[str, FSNode] = field(default_factory=dict)
    mode: int = 0o755

    def is_dir(self) -> bool:
        return True

    @property
    def size(self) -> int:
        """Standard simulated directory block size (4096 bytes)."""
        return 4096

    def add_child(self, node: FSNode) -> None:
        """Add or update a child node."""
        self.children[node.name] = node
        self.modified_at = time.time()

    def remove_child(self, name: str) -> FSNode:
        """Remove and return a child node."""
        node = self.children.pop(name)
        self.modified_at = time.time()
        return node

    def get_child(self, name: str) -> Optional[FSNode]:
        """Retrieve a child node by name, or None if absent."""
        return self.children.get(name)

    def list_names(self) -> list[str]:
        """Return child names sorted alphabetically."""
        return sorted(self.children.keys())


# ==============================================================================
# Virtual Filesystem Engine
# ==============================================================================

class VirtualFileSystem:
    """
    Simulated Linux In-Memory Virtual Filesystem.

    Completely isolated from the host operating system. Manages virtual directory
    navigation, file read/write, path normalization, and root-clamped traversal.
    """

    def __init__(
        self,
        default_cwd: str = "/",
        root: Optional[DirectoryNode] = None,
    ) -> None:
        """
        Initialize an independent virtual filesystem.

        Starts at the root directory '/' by default unless a valid default_cwd is explicitly provided.
        Validates that default_cwd resolves to an existing virtual directory.
        """
        self.root: DirectoryNode = root if root is not None else DirectoryNode(name="")
        self._cwd: str = "/"

        target = self.resolve_path(default_cwd)
        node = self._traverse_to_node(target)
        if node is None:
            raise VFSFileNotFoundError(
                f"Cannot initialize VFS with cwd '{default_cwd}': No such file or directory"
            )
        if not node.is_dir():
            raise VFSNotADirectoryError(
                f"Cannot initialize VFS with cwd '{default_cwd}': Not a directory"
            )
        self._cwd = target

    @property
    def cwd(self) -> str:
        """Return the current working directory absolute path."""
        return self._cwd

    # --------------------------------------------------------------------------
    # Path Resolution & Validation
    # --------------------------------------------------------------------------

    @staticmethod
    def validate_name(name: str) -> None:
        """
        Validate an individual directory or file entry name.

        Rejects empty names, slashes, null bytes, and reserved relative navigation tokens.
        """
        if not name or not isinstance(name, str):
            raise VFSInvalidPathError("Node name cannot be empty.")
        if "/" in name or "\\" in name:
            raise VFSInvalidPathError(f"Node name cannot contain path separators: '{name}'")
        if "\0" in name:
            raise VFSInvalidPathError("Node name cannot contain null bytes.")
        if name in (".", ".."):
            raise VFSInvalidPathError(f"Reserved navigation token cannot be a node name: '{name}'")

    def resolve_path(self, path: str) -> str:
        """
        Resolve any absolute or relative path to a canonical, root-clamped POSIX path.

        - Handles relative paths against self._cwd.
        - Normalizes '.' (current directory) and '..' (parent directory).
        - Clamps at '/': attempts to traverse above root clamp safely to '/',
          preventing any path escape.
        """
        if not isinstance(path, str):
            raise VFSInvalidPathError("Path must be a string.")

        path = path.strip()
        if not path:
            return self._cwd

        # Check for null bytes
        if "\0" in path:
            raise VFSInvalidPathError("Path cannot contain null bytes.")

        # Determine starting segments
        if path.startswith("/"):
            segments: list[str] = []
        else:
            segments = [s for s in self._cwd.split("/") if s]

        # Process each segment in the given path
        raw_parts = path.split("/")
        for part in raw_parts:
            if not part or part == ".":
                continue
            elif part == "..":
                if segments:
                    segments.pop()
                # If segments is empty, clamping keeps it at root (do nothing)
            else:
                segments.append(part)

        return "/" + "/".join(segments)

    def _traverse_to_node(self, resolved_path: str) -> Optional[FSNode]:
        """Traverse the in-memory tree to retrieve the node at resolved_path."""
        if resolved_path == "/":
            return self.root

        parts = [p for p in resolved_path.split("/") if p]
        current: FSNode = self.root

        for part in parts:
            if not current.is_dir():
                return None
            assert isinstance(current, DirectoryNode)
            child = current.get_child(part)
            if child is None:
                return None
            current = child

        return current

    # --------------------------------------------------------------------------
    # Navigation & Directory Inspection
    # --------------------------------------------------------------------------

    def pwd(self) -> str:
        """Return the current working directory."""
        return self._cwd

    def cd(self, path: str) -> None:
        """
        Change current working directory.

        Raises VFSFileNotFoundError if the target path does not exist.
        Raises VFSNotADirectoryError if the target path is a file.
        """
        target = self.resolve_path(path)
        node = self._traverse_to_node(target)

        if node is None:
            raise VFSFileNotFoundError(f"bash: cd: {path}: No such file or directory")
        if not node.is_dir():
            raise VFSNotADirectoryError(f"bash: cd: {path}: Not a directory")

        self._cwd = target

    def ls(self, path: Optional[str] = None) -> list[str]:
        """
        List directory contents sorted alphabetically.

        If a file path is provided, returns [filename].
        Raises VFSFileNotFoundError if path does not exist.
        """
        target = self.resolve_path(path if path is not None else self._cwd)
        node = self._traverse_to_node(target)

        if node is None:
            raise VFSFileNotFoundError(f"ls: cannot access '{path}': No such file or directory")

        if node.is_file():
            return [node.name]

        assert isinstance(node, DirectoryNode)
        return node.list_names()

    # --------------------------------------------------------------------------
    # Node Queries
    # --------------------------------------------------------------------------

    def exists(self, path: str) -> bool:
        """Check whether a path exists in the virtual filesystem."""
        return self._traverse_to_node(self.resolve_path(path)) is not None

    def is_dir(self, path: str) -> bool:
        """Return True if path exists and is a directory."""
        node = self._traverse_to_node(self.resolve_path(path))
        return node.is_dir() if node else False

    def is_file(self, path: str) -> bool:
        """Return True if path exists and is a regular file."""
        node = self._traverse_to_node(self.resolve_path(path))
        return node.is_file() if node else False

    def stat(self, path: str) -> dict:
        """
        Return simulated Linux stat metadata for a node.

        Raises VFSFileNotFoundError if node does not exist.
        """
        target = self.resolve_path(path)
        node = self._traverse_to_node(target)
        if node is None:
            raise VFSFileNotFoundError(f"stat: cannot stat '{path}': No such file or directory")

        return {
            "name": node.name or "/",
            "path": target,
            "is_dir": node.is_dir(),
            "is_file": node.is_file(),
            "size": node.size,
            "owner": node.owner,
            "group": node.group,
            "mode": oct(node.mode),
            "created_at": node.created_at,
            "modified_at": node.modified_at,
        }

    # --------------------------------------------------------------------------
    # Mutation Operations (Directories & Files)
    # --------------------------------------------------------------------------

    def mkdir(
        self,
        path: str,
        parents: bool = False,
        mode: int = 0o755,
        owner: str = "root",
        group: str = "root",
    ) -> None:
        """
        Create a virtual directory in memory.

        If parents=True, missing intermediate directories will be created.
        """
        target = self.resolve_path(path)
        if target == "/":
            raise VFSFileExistsError("mkdir: cannot create directory '/': File exists")

        parts = [p for p in target.split("/") if p]
        current: DirectoryNode = self.root

        for idx, part in enumerate(parts):
            self.validate_name(part)
            is_last = (idx == len(parts) - 1)
            child = current.get_child(part)

            if child is not None:
                if is_last:
                    raise VFSFileExistsError(f"mkdir: cannot create directory '{path}': File exists")
                if not child.is_dir():
                    raise VFSNotADirectoryError(f"mkdir: cannot create directory '{path}': Not a directory")
                assert isinstance(child, DirectoryNode)
                current = child
            else:
                if is_last or parents:
                    new_dir = DirectoryNode(
                        name=part,
                        owner=owner,
                        group=group,
                        mode=mode,
                    )
                    current.add_child(new_dir)
                    current = new_dir
                else:
                    raise VFSFileNotFoundError(
                        f"mkdir: cannot create directory '{path}': No such file or directory"
                    )

    def write_file(
        self,
        path: str,
        content: str,
        create_parents: bool = False,
        mode: int = 0o644,
        owner: str = "root",
        group: str = "root",
    ) -> None:
        """
        Write or overwrite text content to a virtual file in memory.

        If create_parents=True, intermediate directories are created automatically.
        """
        target = self.resolve_path(path)
        if target == "/":
            raise VFSIsADirectoryError("Cannot write to root directory '/' as a file.")

        parts = [p for p in target.split("/") if p]
        file_name = parts[-1]
        self.validate_name(file_name)

        parent_parts = parts[:-1]
        parent_path = "/" + "/".join(parent_parts)

        # Ensure parent directory exists
        if not self.exists(parent_path):
            if create_parents:
                self.mkdir(parent_path, parents=True)
            else:
                raise VFSFileNotFoundError(f"No such directory: '{parent_path}'")

        parent_node = self._traverse_to_node(parent_path)
        if not parent_node or not parent_node.is_dir():
            raise VFSNotADirectoryError(f"Parent path is not a directory: '{parent_path}'")
        assert isinstance(parent_node, DirectoryNode)

        existing_child = parent_node.get_child(file_name)
        if existing_child is not None:
            if existing_child.is_dir():
                raise VFSIsADirectoryError(f"Cannot overwrite directory with file: '{target}'")
            assert isinstance(existing_child, FileNode)
            existing_child.write(content)
        else:
            new_file = FileNode(
                name=file_name,
                content=content,
                owner=owner,
                group=group,
                mode=mode,
            )
            parent_node.add_child(new_file)

    def read_file(self, path: str) -> str:
        """
        Read the text content of a virtual file.

        Raises VFSFileNotFoundError if file does not exist.
        Raises VFSIsADirectoryError if path points to a directory.
        """
        target = self.resolve_path(path)
        node = self._traverse_to_node(target)

        if node is None:
            raise VFSFileNotFoundError(f"cat: {path}: No such file or directory")
        if node.is_dir():
            raise VFSIsADirectoryError(f"cat: {path}: Is a directory")

        assert isinstance(node, FileNode)
        return node.read()


# ==============================================================================
# Initial Filesystem Factory
# ==============================================================================

def create_default_filesystem() -> VirtualFileSystem:
    """
    Construct and return a fresh, independent VirtualFileSystem pre-populated
    with the default DECEPTRA honeypot directory structure and fictional Linux files.
    """
    vfs = VirtualFileSystem(default_cwd="/")

    # Initial directories to create
    directories = [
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

    for d in directories:
        vfs.mkdir(d, parents=True)

    # Initial fictional configuration files
    hostname_content = "deceptra-srv-01\n"

    passwd_content = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync:/bin:/bin/sync\n"
        "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
        "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
        "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
        "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
        "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
        "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n"
        "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
        "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
        "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n"
        "gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
        "systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\n"
        "messagebus:x:102:105::/nonexistent:/usr/sbin/nologin\n"
        "systemd-timesync:x:103:106:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin\n"
        "syslog:x:104:111::/home/syslog:/usr/sbin/nologin\n"
        "_apt:x:105:65534::/nonexistent:/usr/sbin/nologin\n"
        "sshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n"
        "admin:x:1000:1000:System Administrator,,,:/home/admin:/bin/bash\n"
    )

    os_release_content = (
        'NAME="Ubuntu"\n'
        'VERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
        'ID=ubuntu\n'
        'ID_LIKE=debian\n'
        'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
        'VERSION_ID="22.04"\n'
        'HOME_URL="https://www.ubuntu.com/"\n'
        'SUPPORT_URL="https://help.ubuntu.com/"\n'
        'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
        'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\n'
        'UBUNTU_CODENAME=jammy\n'
    )

    vfs.write_file("/etc/hostname", hostname_content)
    vfs.write_file("/etc/passwd", passwd_content)
    vfs.write_file("/etc/os-release", os_release_content)

    # Set default working directory for a simulated root login session
    vfs.cd("/root")

    return vfs
