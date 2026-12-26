"""Public, synthetic-only Streamlit entry point.

Run this file (not dashboard.py) on a shared hosting service.
The demo database lives in a fresh temporary directory and is never
copied from or written into the developer's operational data directory.
"""

from pathlib import Path
from tempfile import TemporaryDirectory

from threat_detection_engine.analysis import analyze_log_files, persist_analysis

ROOT = Path(__file__).resolve().parent


class PublicDemoResource:
    """Own the temporary directory for the lifetime of the cached resource."""

    def __init__(self):
        self._directory = TemporaryDirectory(prefix="tde-public-")
        self.database_path = Path(self._directory.name) / "synthetic.db"

    def close(self):
        self._directory.cleanup()


def create_public_demo():
    """Initialize only the two bundled synthetic CSVs in a disposable database."""
    analysis = analyze_log_files((
        ROOT / "data" / "samples" / "authentication.csv",
        ROOT / "data" / "samples" / "password_spraying.csv",
    ))
    resource = PublicDemoResource()
    try:
        persist_analysis(resource.database_path, analysis)
    except BaseException:
        resource.close()
        raise
    return resource


if __name__ == "__main__":
    import streamlit as st
    from dashboard import main

    # Streamlit protects initialization of its shared cached resource. The
    # temporary-directory owner stays alive while this resource is cached.
    # No public action writes to the database after initialization.
    cached_demo = st.cache_resource(show_spinner=False)(create_public_demo)
    main(public_demo_factory=cached_demo)
