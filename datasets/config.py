"""SHEN Datasets Configuration and Metadata.

Defines schemas, paths, and attributes for candidate cybersecurity research datasets:
1. ToN-IoT (Mixed OS, host, IoT and network telemetry - Primary dataset)
2. CSE-CIC-IDS2018 (Large-scale network intrusion telemetry)
3. UNSW-NB15 (Independent external network attack benchmark)
"""
from __future__ import annotations
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATASETS_DIR = BASE_DIR / "data" / "datasets"

DATASET_CONFIGS = {
    "ton_iot": {
        "name": "ToN-IoT Cybersecurity Dataset",
        "description": "Telemetry from heterogeneous IoT/IIoT, OS, and network systems with multi-vector attacks.",
        "source_url": "https://research.unsw.edu.au/projects/toniot-datasets",
        "license": "Creative Commons Attribution 4.0 International (CC BY 4.0)",
        "label_col": "label",
        "type_col": "type",
        "dir": DATASETS_DIR / "ton_iot",
    },
    "cic_ids_2018": {
        "name": "CSE-CIC-IDS2018 Intrusion Dataset",
        "description": "Realistic network traffic capturing modern DDoS, Web attacks, Infiltration and Botnets.",
        "source_url": "https://www.unb.ca/cic/datasets/ids-2018.html",
        "license": "Open Data Commons Open Database License (ODbL) / Research Use Only",
        "label_col": "Label",
        "type_col": "Label",
        "dir": DATASETS_DIR / "cic_ids_2018",
    },
    "unsw_nb15": {
        "name": "UNSW-NB15 Benchmark Dataset",
        "description": "Network intrusion dataset with contemporary attack types synthesized in IXIA laboratory.",
        "source_url": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        "license": "UNSW Cyber Research Data Agreement",
        "label_col": "label",
        "type_col": "attack_cat",
        "dir": DATASETS_DIR / "unsw_nb15",
    },
}

CANONICAL_FEATURES = [
    "event_type_code",
    "process_category_code",
    "priority_code",
    "privilege_indicator",
    "network_indicator",
    "event_frequency",
    "hour_of_day",
    "file_access_indicator",
]
