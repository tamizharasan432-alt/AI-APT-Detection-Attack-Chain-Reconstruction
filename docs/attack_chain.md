# Attack Chain Reconstruction

Malicious detection windows are correlated using shared user/host identity and temporal proximity. Connected components become candidate chains. Each chain is ordered chronologically and includes contributing detections, users, hosts, stages and correlation confidence.

Only evidence-supported stages are emitted; the sample directly supports lateral-movement risk.
