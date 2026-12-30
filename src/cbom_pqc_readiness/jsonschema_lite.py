"""Minimal, dependency-free JSON Schema (draft-07) validator.

It implements the keywords used by the official CycloneDX 1.6 and 1.7 JSON
schemas, which are vendored under ``data/schemas``. The validator stays offline
and adds no runtime dependency.

Supported keywords: $ref (local and sibling-file references), type, enum, const,
properties, patternProperties, additionalProperties, required, items (schema or
tuple), additionalItems, minItems, maxItems, uniqueItems, minLength, maxLength,
pattern, minimum, maximum, exclusiveMinimum, exclusiveMaximum, multipleOf,
allOf, anyOf, oneOf, not, if/then/else, dependencies, propertyNames and boolean
schemas.

``format`` is treated as an annotation, as draft-07 permits (section 7.1 of
draft-07 says format validation is optional and not required for
interoperability).
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources
from typing import Any
from urllib.parse import unquote

Schema = dict[str, Any] | bool


class SchemaError(Exception):
    """Raised when a schema or reference cannot be resolved."""


@lru_cache(maxsize=8)
def _load_schema_file(spec_version: str, filename: str) -> dict[str, Any]:
    path = resources.files("cbom_pqc_readiness.data").joinpath("schemas").joinpath(spec_version).joinpath(filename)
    return json.loads(path.read_text(encoding="utf-8"))


def _json_equal(a: Any, b: Any) -> bool:
    """JSON equality: booleans are distinct from numbers."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return False
    return a == b


def _type_matches(instance: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(instance, dict)
    if expected == "array":
        return isinstance(instance, list)
    if expected == "string":
        return isinstance(instance, str)
    if expected == "boolean":
        return isinstance(instance, bool)
    if expected == "null":
        return instance is None
    if expected == "integer":
        if isinstance(instance, bool):
            return False
        if isinstance(instance, int):
            return True
        return isinstance(instance, float) and instance.is_integer()
    if expected == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    raise SchemaError(f"Unknown JSON Schema type {expected!r}")


def _pointer(doc: Any, fragment: str) -> Any:
    if fragment in ("", "#"):
        return doc
    if not fragment.startswith("#/"):
        raise SchemaError(f"Unsupported JSON pointer {fragment!r}")
    node = doc
    for raw in fragment[2:].split("/"):
        part = unquote(raw).replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            raise SchemaError(f"Unresolvable JSON pointer {fragment!r}")
    return node


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


class Draft7Validator:
    """Validate instances against one CycloneDX schema version."""

    def __init__(self, spec_version: str) -> None:
        self.spec_version = spec_version
        self.root_file = f"bom-{spec_version}.schema.json"
        self._regex: dict[str, re.Pattern[str]] = {}

    def _document(self, filename: str) -> dict[str, Any]:
        return _load_schema_file(self.spec_version, filename)

    def _resolve(self, ref: str, current_file: str) -> tuple[Schema, str]:
        file_part, _, fragment = ref.partition("#")
        filename = file_part or current_file
        doc = self._document(filename)
        target = _pointer(doc, "#" + fragment if fragment else "")
        if not isinstance(target, (dict, bool)):
            raise SchemaError(f"Reference {ref!r} does not point to a schema")
        return target, filename

    def _pattern(self, pattern: str) -> re.Pattern[str]:
        if pattern not in self._regex:
            self._regex[pattern] = re.compile(pattern)
        return self._regex[pattern]

    def iter_errors(self, instance: Any) -> list[tuple[str, str]]:
        errors: list[tuple[str, str]] = []
        self._validate(instance, self._document(self.root_file), self.root_file, "", errors, 0)
        return errors

    def _validate(
        self,
        inst: Any,
        schema: Schema,
        filename: str,
        path: str,
        errors: list[tuple[str, str]],
        depth: int,
    ) -> None:
        if depth > 200:
            raise SchemaError("Schema nesting limit exceeded")
        if schema is True:
            return
        if schema is False:
            errors.append((path or "$", "Schema 'false' rejects every value."))
            return

        if "$ref" in schema:
            target, target_file = self._resolve(schema["$ref"], filename)
            self._validate(inst, target, target_file, path, errors, depth + 1)

        here = path or "$"

        if "type" in schema:
            expected = schema["type"]
            types = expected if isinstance(expected, list) else [expected]
            if not any(_type_matches(inst, t) for t in types):
                errors.append((here, f"Expected type {' or '.join(types)}, got {_kind(inst)}."))

        if "enum" in schema and not any(_json_equal(inst, v) for v in schema["enum"]):
            errors.append((here, f"Value {json.dumps(inst)} is not one of {json.dumps(schema['enum'])}."))

        if "const" in schema and not _json_equal(inst, schema["const"]):
            errors.append((here, f"Value {json.dumps(inst)} must equal {json.dumps(schema['const'])}."))

        if isinstance(inst, dict):
            self._object(inst, schema, filename, path, errors, depth)
        elif isinstance(inst, list):
            self._array(inst, schema, filename, path, errors, depth)
        elif isinstance(inst, str):
            if "minLength" in schema and len(inst) < schema["minLength"]:
                errors.append((here, f"String is shorter than minLength {schema['minLength']}."))
            if "maxLength" in schema and len(inst) > schema["maxLength"]:
                errors.append((here, f"String is longer than maxLength {schema['maxLength']}."))
            if "pattern" in schema and not self._pattern(schema["pattern"]).search(inst):
                errors.append((here, f"String {inst!r} does not match pattern {schema['pattern']!r}."))
        elif isinstance(inst, (int, float)) and not isinstance(inst, bool):
            if "minimum" in schema and inst < schema["minimum"]:
                errors.append((here, f"Value {inst} is below minimum {schema['minimum']}."))
            if "maximum" in schema and inst > schema["maximum"]:
                errors.append((here, f"Value {inst} is above maximum {schema['maximum']}."))
            excl_min = schema.get("exclusiveMinimum")
            if isinstance(excl_min, (int, float)) and not isinstance(excl_min, bool) and inst <= excl_min:
                errors.append((here, f"Value {inst} is not above exclusiveMinimum {excl_min}."))
            excl_max = schema.get("exclusiveMaximum")
            if isinstance(excl_max, (int, float)) and not isinstance(excl_max, bool) and inst >= excl_max:
                errors.append((here, f"Value {inst} is not below exclusiveMaximum {excl_max}."))
            if schema.get("multipleOf") and (inst / schema["multipleOf"]) % 1 != 0:
                errors.append((here, f"Value {inst} is not a multiple of {schema['multipleOf']}."))

        for sub in schema.get("allOf", []):
            self._validate(inst, sub, filename, path, errors, depth + 1)

        if "anyOf" in schema and not any(
            self._passes(inst, sub, filename, depth) for sub in schema["anyOf"]
        ):
            errors.append((here, "Value does not match any allowed schema (anyOf)."))

        if "oneOf" in schema:
            matches = sum(1 for sub in schema["oneOf"] if self._passes(inst, sub, filename, depth))
            if matches != 1:
                errors.append((here, f"Value must match exactly one allowed schema (oneOf); matched {matches}."))

        if "not" in schema and self._passes(inst, schema["not"], filename, depth):
            errors.append((here, "Value matches a schema that is not allowed (not)."))

        if "if" in schema:
            branch = "then" if self._passes(inst, schema["if"], filename, depth) else "else"
            if branch in schema:
                self._validate(inst, schema[branch], filename, path, errors, depth + 1)

    def _passes(self, inst: Any, schema: Schema, filename: str, depth: int) -> bool:
        probe: list[tuple[str, str]] = []
        self._validate(inst, schema, filename, "", probe, depth + 1)
        return not probe

    def _object(
        self,
        inst: dict[str, Any],
        schema: dict[str, Any],
        filename: str,
        path: str,
        errors: list[tuple[str, str]],
        depth: int,
    ) -> None:
        here = path or "$"
        for key in schema.get("required", []):
            if key not in inst:
                errors.append((here, f"Missing required property {key!r}."))

        props = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        additional = schema.get("additionalProperties", True)
        for key, value in inst.items():
            child = f"{path}/{_escape(key)}"
            matched = False
            if key in props:
                matched = True
                self._validate(value, props[key], filename, child, errors, depth + 1)
            for pat, sub in patterns.items():
                if self._pattern(pat).search(key):
                    matched = True
                    self._validate(value, sub, filename, child, errors, depth + 1)
            if not matched and additional is not True:
                if additional is False:
                    errors.append((child, f"Additional property {key!r} is not allowed."))
                else:
                    self._validate(value, additional, filename, child, errors, depth + 1)

        if "propertyNames" in schema:
            for key in inst:
                self._validate(key, schema["propertyNames"], filename, f"{path}/{_escape(key)}", errors, depth + 1)

        for key, dep in schema.get("dependencies", {}).items():
            if key not in inst:
                continue
            if isinstance(dep, list):
                for req in dep:
                    if req not in inst:
                        errors.append((here, f"Property {key!r} requires property {req!r}."))
            else:
                self._validate(inst, dep, filename, path, errors, depth + 1)

    def _array(
        self,
        inst: list[Any],
        schema: dict[str, Any],
        filename: str,
        path: str,
        errors: list[tuple[str, str]],
        depth: int,
    ) -> None:
        here = path or "$"
        items = schema.get("items")
        if isinstance(items, list):
            for idx, sub in enumerate(items):
                if idx < len(inst):
                    self._validate(inst[idx], sub, filename, f"{path}/{idx}", errors, depth + 1)
            extra = schema.get("additionalItems", True)
            if len(inst) > len(items) and extra is not True:
                for idx in range(len(items), len(inst)):
                    if extra is False:
                        errors.append((f"{path}/{idx}", "Additional array item is not allowed."))
                    else:
                        self._validate(inst[idx], extra, filename, f"{path}/{idx}", errors, depth + 1)
        elif items is not None:
            for idx, value in enumerate(inst):
                self._validate(value, items, filename, f"{path}/{idx}", errors, depth + 1)

        if "minItems" in schema and len(inst) < schema["minItems"]:
            errors.append((here, f"Array has fewer than minItems {schema['minItems']}."))
        if "maxItems" in schema and len(inst) > schema["maxItems"]:
            errors.append((here, f"Array has more than maxItems {schema['maxItems']}."))
        if schema.get("uniqueItems"):
            for i in range(len(inst)):
                for j in range(i + 1, len(inst)):
                    if _json_equal(inst[i], inst[j]):
                        errors.append((here, f"Array items {i} and {j} are duplicates (uniqueItems)."))
                        break


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    if value is None:
        return "null"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    return type(value).__name__


def validate_against_cyclonedx_schema(instance: Any, spec_version: str) -> list[tuple[str, str]]:
    """Return (path, message) pairs for each schema violation; empty if valid."""
    return Draft7Validator(spec_version).iter_errors(instance)
