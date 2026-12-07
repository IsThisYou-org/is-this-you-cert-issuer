"""Every OpenAPI example has to satisfy the schema it is attached to."""

from pathlib import Path

import yaml
from jsonschema.validators import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]


def test_examples_validate_against_their_schemas():
    spec = yaml.safe_load((ROOT / "openapi.yaml").read_text(encoding="utf-8"))
    for path, path_item in spec["paths"].items():
        for method, operation in path_item.items():
            if method not in ("get", "post", "put", "delete"):
                continue
            _check_content(spec, operation.get("requestBody", {}).get("content", {}), f"{method} {path} body")
            for status, response in operation.get("responses", {}).items():
                _check_content(spec, response.get("content", {}), f"{method} {path} {status}")


def _check_content(spec, content, where):
    for media, body in content.items():
        schema = body.get("schema")
        if schema is None:
            continue
        resolved = _resolve(spec, schema)
        for name, example in body.get("examples", {}).items():
            try:
                Draft202012Validator(resolved).validate(example["value"])
            except Exception as exc:
                raise AssertionError(f"{where} {media} example {name} does not match its schema") from exc


def _resolve(spec, node):
    if isinstance(node, dict) and set(node) == {"$ref"}:
        current = spec
        for part in node["$ref"][2:].split("/"):
            current = current[part.replace("~1", "/").replace("~0", "~")]
        return _resolve(spec, current)
    if isinstance(node, dict):
        return {key: _resolve(spec, value) for key, value in node.items()}
    if isinstance(node, list):
        return [_resolve(spec, value) for value in node]
    return node
