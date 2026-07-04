# Trust Score Calculator

A small Python package for computing a weighted trust score, assigning a risk level, and producing tamper-evident evidence.

## Features

- Calculates a weighted score from six inputs
- Normalizes weights automatically unless strict mode is enabled
- Assigns a risk level from low to critical
- Generates a SHA-256 integrity hash for evidence
- Optionally emits OpenTelemetry traces to Jaeger

## Requirements

- Python 3.8+
- Docker Desktop and Docker Compose (optional, for Jaeger)

## Installation

```powershell
pip install -r requirements.txt
```

## Usage

```python
from trust_score import calculate_trust_score

result = calculate_trust_score(
    scores=[80, 90, 70, 85, 60, 75],
    weights=[0.3, 0.25, 0.2, 0.15, 0.05, 0.05],
)

print(result["weighted_score"])
print(result["risk_level_str"])
```

## Running the demo

```powershell
python run_traced.py
```

This prints the computed score, the risk level, and the evidence hash.

## Observability with Jaeger

If you want to inspect traces:

```powershell
docker-compose up -d jaeger
python run_traced.py
```

Then open http://localhost:16686 and search for the service `trust-score-calculator`.

## Testing

```powershell
pytest -q
```

