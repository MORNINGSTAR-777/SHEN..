"""Vercel Python Serverless entrypoint for SHEN FastAPI application."""
import os
import sys
from pathlib import Path

# Add project root to sys.path so all internal packages are discoverable
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app
