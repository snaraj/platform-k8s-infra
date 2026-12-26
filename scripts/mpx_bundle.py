"""Exact public Deployment inputs, separate from the chart inventory."""
import hashlib
from pathlib import Path
import stat


# These checksums cover public zero-digest bytes including the document
# header. Never normalize or substitute a release image before checking.
DEPLOYMENTS = {
    "mpx/0.3.0/library.yaml": "6d3474493ebf3de0e245c4b76ca2368669f2a8c57f3618c43e825de2390b128f",
    "mpx/0.4.0/library.yaml": "f80512d8042b82f53c3a6c13133ca9fa92846ee2f6bbc9b1d3c2da9cfd3bfced",
}
VERSIONS = frozenset(Path(name).parent.name for name in DEPLOYMENTS)
RESOURCES = frozenset(f"mpx/{version}/kustomization.yaml" for version in VERSIONS)
FILES = RESOURCES.union(DEPLOYMENTS)
LOCAL_ONLY = (b"apiVersion: kustomize.config.k8s.io/v1beta1\n"
              b"kind: Kustomization\n"
              b"resources:\n"
              b"  - library.yaml\n")


def matches(path: str, payload: bytes) -> bool:
    if path in DEPLOYMENTS:
        return hashlib.sha256(payload).hexdigest() == DEPLOYMENTS[path]
    return path in RESOURCES and payload == LOCAL_ONLY


def check_directory(directory: Path, names) -> None:
    # Include dotfiles and empty directories. Check parents before descent.
    if (directory.is_symlink() or not directory.is_dir()
            or {entry.name for entry in directory.iterdir()} != names):
        raise ValueError("unexpected MPX directory layout")


def check(root: Path) -> None:
    directory = root / "mpx"
    check_directory(directory, VERSIONS)
    for version in VERSIONS:
        check_directory(directory / version, {"library.yaml", "kustomization.yaml"})
    for relative in FILES:
        path = root / relative
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111 or info.st_size > 4096:
            raise ValueError("expected a small non-executable MPX file")
        if not matches(relative, path.read_bytes()):
            raise ValueError("MPX bundle differs from the reviewed bytes")
