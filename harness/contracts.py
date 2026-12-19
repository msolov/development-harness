"""Validate the small JSON Schema subset used by the protocol."""
import json
from pathlib import Path

SCHEMAS = Path(__file__).with_name("contracts")
MAX_MESSAGE = 256 * 1024


class Blocked(Exception):
    """The run cannot safely proceed."""


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Blocked("Duplicate JSON object key")
        result[key] = value
    return result


def _invalid_constant(_):
    raise Blocked("Non-finite JSON number")


def decode(raw, *, limit=MAX_MESSAGE):
    if len(raw) > limit:
        raise Blocked("JSON message exceeds size limit")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_invalid_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Blocked("Malformed UTF-8 JSON message") from exc


def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def validate(name, value):
    schema = json.loads((SCHEMAS / f"{name}.json").read_text())
    _check(schema, value, name, schema)
    return value


def _check(schema, value, path, root):
    if "$ref" in schema:
        schema = root["$defs"][schema["$ref"].removeprefix("#/$defs/")]
    types = {"object": dict, "array": list, "string": str,
             "integer": int, "boolean": bool, "null": type(None)}
    permitted = schema["type"]
    if isinstance(permitted, str):
        permitted = [permitted]
    if type(value) not in [types[item] for item in permitted]:
        raise Blocked(f"Invalid type at {path}")
    if "enum" in schema and value not in schema["enum"]:
        raise Blocked(f"Invalid value at {path}")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeError as exc:
            raise Blocked(f"Invalid Unicode at {path}") from exc
    elif isinstance(value, dict):
        if value.keys() != schema["properties"].keys():
            raise Blocked(f"Missing or unexpected fields at {path}")
        for key, field in schema["properties"].items():
            _check(field, value[key], f"{path}.{key}", root)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _check(schema["items"], item, f"{path}[{index}]", root)
