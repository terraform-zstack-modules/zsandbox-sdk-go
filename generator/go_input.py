"""Adapt Go representation while leaving the exported API contract untouched."""
import sys
import json
from pathlib import Path


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def dump(doc, path):
    Path(path).write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def annotate(node):
    if isinstance(node, list):
        for child in node:
            annotate(child)
    elif isinstance(node, dict):
        if node.get("format") == "uuid":
            node["x-go-type"] = "string"
        for child in node.values():
            annotate(child)


doc = load(sys.argv[1])
annotate(doc)
execution = doc["components"]["schemas"]["AgentSandboxExecution"]["properties"]
for key in ("startedAtMS", "endedAtMS"):
    execution[key]["x-go-type"] = "int64"
event = doc["paths"]["/api/v1alpha1/sandboxes/{id}/executions/{eid}/events"]["get"]
for param in event["parameters"]:
    if param["name"] in {"after", "Last-Event-ID"}:
        param["schema"]["x-go-type"] = "uint64"
dump(doc, sys.argv[2])
