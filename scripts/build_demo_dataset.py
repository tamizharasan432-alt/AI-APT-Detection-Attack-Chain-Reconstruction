from pathlib import Path
import pandas as pd
from src.ingestion.lanl_loader import load_auth, load_proc, load_flows, load_redteam
from src.normalization.schema import normalize_auth, normalize_proc, normalize_flow, join_redteam_labels
from src.features.feature_engineering import build_windows_for_entity

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "processed"
OUT.mkdir(parents=True, exist_ok=True)

def main():
    auth = list(load_auth(str(RAW / "sample_auth.txt")))
    proc = list(load_proc(str(RAW / "sample_proc.txt")))
    flows = list(load_flows(str(RAW / "sample_flows.txt")))
    red = list(load_redteam(str(RAW / "sample_redteam.txt")))
    events = [normalize_auth(e) for e in auth] + [normalize_proc(e) for e in proc] + [normalize_flow(e) for e in flows]
    events = join_redteam_labels(sorted(events, key=lambda e: e.timestamp), red)
    users = sorted({e.username for e in events if e.username})
    all_net = [e for e in events if e.event_source == "network"]
    windows = []
    for user in users:
        user_events = [e for e in events if e.username == user]
        windows.extend(build_windows_for_entity(user, user_events, window_size=3600, step=1800, all_network_events=all_net))
    df = pd.DataFrame([w.to_dict() for w in windows])
    # Drop booleans into numeric form for the ML model while retaining labels.
    for c in ["first_seen_process_flag", "new_destination_after_auth_flag"]:
        df[c] = df[c].astype(int)
    df.to_csv(OUT / "windowed_features.csv", index=False)
    return df

if __name__ == "__main__":
    df = main()
    print(f"Wrote {len(df)} feature windows to data/processed/windowed_features.csv")
