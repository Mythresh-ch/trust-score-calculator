import json
from pathlib import Path
from typing import Dict

import importlib.resources as resources
import jsonschema


def _load_schema() -> Dict:
    try:
        return json.loads(
            resources.files(__package__).joinpath("schema.json").read_text(encoding="utf-8")
        )
    except AttributeError:
        with resources.path(__package__, "schema.json") as path:
            return json.loads(Path(path).read_text(encoding="utf-8"))


def validate_evidence(evidence: Dict) -> bool:
    """
    Validate evidence JSON against schema.
    Raises jsonschema.ValidationError if invalid.
    """
    schema = _load_schema()
    jsonschema.validate(instance=evidence, schema=schema)
    return True