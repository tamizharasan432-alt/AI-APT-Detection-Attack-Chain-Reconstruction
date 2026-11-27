# Architecture

Raw LANL/sample logs → ingestion → normalization → windowed feature engineering → AI/ML detection → event correlation → attack-chain reconstruction → risk scoring → alert manager → Streamlit SOC dashboard.

The implementation is intentionally defensive and uses offline/sample data for the packaged demonstration.
