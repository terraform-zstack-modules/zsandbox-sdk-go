"""Verify the published tenant export against all vendored inputs."""
import argparse
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
INPUTS = {
    "sandbox.openapi.json": ROOT / "sandbox.openapi.json",
    "operations.json": ROOT / "operations.json",
    "baseline.json": ROOT / "baseline.json",
    "policy/compatibility.go": ROOT.parent / "internal/contractpolicy/compatibility.go",
    "policy/decode.go": ROOT.parent / "internal/contractpolicy/decode.go",
}
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def verify(candidate, upstream=None):
    manifest_path = ROOT / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    if manifest["schema"] != "zsandbox.tenant-contract/v1" or set(manifest["files"]) != set(INPUTS):
        raise ValueError("unexpected tenant export manifest")
    for name, path in INPUTS.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != manifest["files"][name]:
            raise ValueError(f"tenant export digest mismatch for {name}")
    if candidate.read_bytes() != INPUTS["sandbox.openapi.json"].read_bytes():
        raise ValueError("candidate OpenAPI differs from the service export")
    doc = json.loads(candidate.read_bytes())
    expected = sorted((verb.upper(), path, entry["operationId"])
                      for path, methods in doc["paths"].items()
                      for verb, entry in methods.items() if verb in METHODS)
    exported = sorted(tuple(row) for row in json.loads(INPUTS["operations.json"].read_bytes()))
    if expected != exported or len({row[2] for row in expected}) != len(expected):
        raise ValueError("operation inventory differs from OpenAPI")
    if upstream is not None:
        if (upstream / "manifest.json").read_bytes() != manifest_path.read_bytes():
            raise ValueError("vendored manifest differs from the supplied service export")
        for name, digest in manifest["files"].items():
            if hashlib.sha256((upstream / name).read_bytes()).hexdigest() != digest:
                raise ValueError(f"supplied service export digest mismatch for {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--upstream", type=Path)
    args = parser.parse_args()
    try:
        verify(args.candidate, args.upstream)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        parser.exit(1, f"Tenant export verification failed: {error}\n")
