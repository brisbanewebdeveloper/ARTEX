"""Verify the reviewed npm graph without installing or running any package."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tarfile


ROOT = Path(__file__).resolve().parents[1]


def verify(directory: str, expected: dict, archives: Path | None) -> None:
    """Check all consumers, including duplicates at nested lock locations."""
    root = ROOT / directory
    manifest = json.loads((root / "package.json").read_bytes())
    packages = json.loads((root / "package-lock.json").read_bytes())["packages"]
    assert packages[""]["dependencies"] == manifest["dependencies"]
    for name, (version, parent, requested) in expected.items():
        key = "node_modules/" + name
        assert [path for path in packages if path.endswith("/" + key) or path == key] == [key]
        consumers = [(path, item["dependencies"][name]) for path, item in packages.items()
                     if name in item.get("dependencies", {})]
        assert consumers == [("node_modules/" + parent, requested)]
        if requested != version and not requested.startswith("^"):
            assert manifest["overrides"][name] == version
        item = packages[key]
        assert item["version"] == version
        assert item["resolved"] == f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
        assert item["integrity"].startswith("sha512-")
        assert len(base64.b64decode(item["integrity"][7:], validate=True)) == 64
        if archives:
            path = archives / (name + ".tgz")
            digest = base64.b64encode(hashlib.sha512(path.read_bytes()).digest()).decode()
            assert item["integrity"] == "sha512-" + digest
            with tarfile.open(path) as archive:
                source = json.load(archive.extractfile("package/package.json"))
            assert source["name"] == name
            for field in ("version", "dependencies", "engines", "license"):
                assert source.get(field) == item.get(field), (name, field)
        print(directory, parent, name, version)
    if directory == "sandbox/rea":
        assert packages["node_modules/@xmldom/xmldom"]["version"] == "0.9.12"
        assert packages["node_modules/xmlbuilder"]["version"] == "15.1.1"
        assert "FROM node:24." in (ROOT / "Dockerfile.mcp-rea").read_text()


if __name__ == "__main__":
    archive_dir = Path(sys.argv[1]) if len(sys.argv) == 2 else None
    verify("sandbox/rea", {"parse5": ("8.1.1", "rea-agents", "8.0.1"),
                           "plist": ("5.0.1", "rea-agents", "5.0.0"),
                           "entities": ("9.0.0", "parse5", "^9.0.0")}, archive_dir)
    verify("web", {"es-toolkit": ("1.53.1", "recharts", "^1.39.3")}, archive_dir)
