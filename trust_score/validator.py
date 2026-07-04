"""Validation helpers for trust score evidence payloads."""

import json
from pathlib import Path
from typing import Any, Dict, Mapping

import importlib.resources as resources
import jsonschema


def _load_schema() -> Dict[str, Any]:
    """Load the JSON schema used to validate evidence dictionaries."""
    try:
        return json.loads(
            resources.files(__package__).joinpath("schema.json").read_text(encoding="utf-8")
        )
    except AttributeError:
        with resources.path(__package__, "schema.json") as path:
            return json.loads(Path(path).read_text(encoding="utf-8"))


def validate_evidence(evidence: Mapping[str, Any]) -> bool:
    """Validate evidence JSON against the packaged schema.

    Raises:
        jsonschema.ValidationError: If the evidence payload does not match the schema.
    """
    schema = _load_schema()
    jsonschema.validate(instance=evidence, schema=schema)
    return True