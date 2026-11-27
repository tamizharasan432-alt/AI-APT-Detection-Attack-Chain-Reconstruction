"""
CODE-CORRECTNESS TEST ONLY.

This runs the ingestion -> normalization -> feature-engineering
pipeline end-to-end against a small HAND-WRITTEN synthetic sample
(data/raw/sample_*.txt), NOT the real LANL dataset (which this
sandbox cannot download — see project notes).

The synthetic sample encodes one deliberate scenario: user U3 fails
authentication twice on host C3, succeeds, then moves C3 -> C7 -> C12
(matching sample_redteam.txt), with a matching new process on C7/C12
and matching network flows between the same hosts. Users U1/U2/U4 are
plain uneventful benign background activity.

Purpose: prove the pipeline code runs correctly and produces the
Day 2 schema/feature shape the rest of the project design depends on.
It is NOT a substitute for running this same code against the real
LANL slice, and no result here should be read as a real detection
metric.
"""
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.ingestion.lanl_loader import load_auth, load_proc, load_flows, load_redteam
from src.normalization.schema import normalize_auth, normalize_proc, normalize_flow, join_redteam_labels
from src.features.feature_engineering import build_windows_for_entity

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "raw")


def test_pipeline_on_sample():
    auth_events = list(load_auth(os.path.join(DATA_DIR, "sample_auth.txt")))
    proc_events = list(load_proc(os.path.join(DATA_DIR, "sample_proc.txt")))
    flow_events = list(load_flows(os.path.join(DATA_DIR, "sample_flows.txt")))
    redteam_events = list(load_redteam(os.path.join(DATA_DIR, "sample_redteam.txt")))

    print(f"[ingestion] loaded {len(auth_events)} auth, {len(proc_events)} proc, "
          f"{len(flow_events)} flow, {len(redteam_events)} redteam events\n")

    normalized = []
    normalized += [normalize_auth(e) for e in auth_events]
    normalized += [normalize_proc(e) for e in proc_events]
    normalized += [normalize_flow(e) for e in flow_events]
    normalized = join_redteam_labels(normalized, redteam_events)
    normalized.sort(key=lambda e: e.timestamp)

    print(f"[normalization] produced {len(normalized)} unified events")
    labeled = [e for e in normalized if e.label]
    print(f"[normalization] {len(labeled)} events matched redteam.txt ground truth:")
    for e in labeled:
        print(f"    t={e.timestamp} user={e.username} {e.source_host}->{e.destination_host} "
              f"stage={e.attack_stage}")
    print()

    # Build per-entity windows for every user present
    users = sorted({e.username for e in normalized if e.username})
    all_windows = []
    for user in users:
        user_events = [e for e in normalized if e.username == user]
        windows = build_windows_for_entity(user, user_events, window_size=3600, step=1800, all_network_events=[e for e in normalized if e.event_source == "network"])
        all_windows.extend(windows)

    print(f"[features] built {len(all_windows)} windows across {len(users)} users\n")

    flagged = [w for w in all_windows if w.is_confirmed_malicious]
    print(f"[features] {len(flagged)} windows contain ground-truth-malicious events:")
    for w in flagged:
        print(f"    {w.window_id}: failed={w.failed_auth_count} success={w.success_auth_count} "
              f"dest_hosts={w.distinct_destination_hosts} new_dest_flag={w.new_destination_after_auth_flag} "
              f"first_seen_proc={w.first_seen_process_flag}")

    # sanity assertions — code-correctness checks, not model performance
    assert len(labeled) == 2, "expected exactly the 2 synthetic redteam events to be matched"
    assert any(w.is_confirmed_malicious for w in all_windows), "at least one window must be flagged"
    u3_windows = [w for w in all_windows if w.entity_user == "U3@DOM1"]
    assert any(w.new_destination_after_auth_flag for w in u3_windows), \
        "U3's lateral-movement hop should trigger the new-destination feature"
    assert any(w.failed_auth_count >= 2 for w in u3_windows), \
        "U3's two failed logons should appear in the failed_auth_count feature"

    print("\n[ALL ASSERTIONS PASSED] — pipeline code is structurally correct "
          "against the synthetic sample.\nThis validates the CODE, not real-world "
          "detection performance, which requires the actual LANL dataset.")



