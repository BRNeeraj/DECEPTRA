"""
AI-Powered Shell & Command Emulation module.

Simulates terminal responses safely using generative/rule-based backends.
CRITICAL SAFETY RULE: Under no circumstances are attacker-supplied commands
executed on the host operating system.
"""

from app.emulator.filesystem import (
    DirectoryNode,
    FileNode,
    FSNode,
    VFSError,
    VFSFileExistsError,
    VFSFileNotFoundError,
    VFSInvalidPathError,
    VFSIsADirectoryError,
    VFSNotADirectoryError,
    VFSPermissionError,
    VirtualFileSystem,
    create_default_filesystem,
)
from app.emulator.shell import (
    CommandResult,
    ShellEmulator,
)

__all__ = [
    "CommandResult",
    "DirectoryNode",
    "FileNode",
    "FSNode",
    "ShellEmulator",
    "VFSError",
    "VFSFileExistsError",
    "VFSFileNotFoundError",
    "VFSInvalidPathError",
    "VFSIsADirectoryError",
    "VFSNotADirectoryError",
    "VFSPermissionError",
    "VirtualFileSystem",
    "create_default_filesystem",
]
