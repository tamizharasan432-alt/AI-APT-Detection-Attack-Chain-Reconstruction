import pandas as pd
from collections import deque


class LiveLogStreamer:
    """
    Real-time IDS event buffer.

    Stores live authentication and network events in memory
    and provides the latest event window for model inference.
    """

    def __init__(self, max_window_size=100):
        self.buffer = deque(maxlen=max_window_size)

    def push_event(self, event: dict):
        """Add a live log event to the buffer."""
        self.buffer.append(event)

    def get_latest_dataframe(self) -> pd.DataFrame:
        """Convert the current event buffer into a DataFrame."""
        return pd.DataFrame(list(self.buffer))