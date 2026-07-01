# Trust Score Calculator with OpenTelemetry and Jaeger

This project now includes OpenTelemetry tracing for the trust score calculation flow and sends spans to Jaeger.

## Requirements

- Python 3.8+
- Docker Desktop
- Docker Compose

## Start Jaeger

From the project root, run:

```powershell
docker-compose up -d jaeger
```

Expected result:
- Jaeger UI becomes available at http://localhost:16686
- OTLP receiver is available on port 4318

## Run the traced calculator

Install dependencies:

```powershell
pip install -r requirements.txt
```

Run the demo script:

```powershell
python run_traced.py
```

Expected result:
- The script prints the weighted score, risk level, and evidence hash.
- Traces are exported to Jaeger.

## View traces in Jaeger

1. Open http://localhost:16686
2. Select the service named `trust-score-calculator`
3. Click "Find Traces"
4. Open a trace to inspect the waterfall view

## What the five spans measure

- `validate_inputs`: validates input length, numeric types, and bounds; records `score_count` and `weight_sum`
- `normalize_weights`: checks whether the supplied weights need normalization and records `original_sum` and `normalized_flag`
- `calculate_weighted_score`: computes the weighted score and records `raw_score` and `final_score`
- `determine_risk_level`: assigns the risk level based on the final score and records `score` and `risk_level`
- `generate_evidence_hash`: hashes the evidence payload and records `hash_algorithm` and `hash_length`

## Windows PowerShell step-by-step

1. Open PowerShell in the project folder.
2. Run:

```powershell
pip install -r requirements.txt
```

3. Start Jaeger:

```powershell
docker-compose up -d jaeger
```

4. Confirm Docker is running and Jaeger is up:

```powershell
docker ps
```

5. Run the traced example:

```powershell
python run_traced.py
```

6. Open the UI:

```powershell
Start-Process http://localhost:16686
```

7. In Jaeger, search for the service `trust-score-calculator` and open the trace waterfall.

## How to know it is working

- The Python script completes without errors.
- Jaeger shows a new trace for the `trust-score-calculator` service.
- The trace contains the five spans listed above.
