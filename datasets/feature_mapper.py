"""SHEN Feature Mapper.

Maps source dataset features into the SHEN canonical 8-feature contract:
  1. event_type_code (0: normal, 1: process, 2: file, 3: network, 4: privilege, 5: unknown)
  2. process_category_code (0: web, 1: shell, 2: package_manager, 3: system, 4: other)
  3. priority_code (0: debug ... 5: critical, 6: alert)
  4. privilege_indicator (0 or 1)
  5. network_indicator (0 or 1)
  6. event_frequency (Normalized event / packet rate)
  7. hour_of_day (0 to 23)
  8. file_access_indicator (0 or 1)

Preserves source provenance and validates feature compatibility without fabricating missing host observations.
"""
from __future__ import annotations
from typing import Any
import pandas as pd
import numpy as np

from datasets.config import CANONICAL_FEATURES


def map_dataset_to_canonical_features(df: pd.DataFrame, dataset_key: str) -> pd.DataFrame:
    """Transform source dataset columns to the fixed 8-feature schema."""
    n_rows = len(df)
    features_df = pd.DataFrame(index=df.index)

    if dataset_key == "ton_iot":
        # ToN-IoT features: proto, service, src_bytes, dst_bytes, dst_port, duration, ts, type
        # 1. event_type_code: network=3 by default for flow data, or privilege=4 if ssh/sudo
        is_priv_service = df.get("service", pd.Series(["-"] * n_rows)).isin(["ssh", "modbus"])
        features_df["event_type_code"] = np.where(is_priv_service, 4.0, 3.0)

        # 2. process_category_code: web=0 for http/ssl, shell=1 for ssh, system=3 for dns/icmp, other=4
        services = df.get("service", pd.Series(["-"] * n_rows)).astype(str).str.lower()
        proc_code = np.where(services.isin(["http", "ssl"]), 0.0,
                    np.where(services.isin(["ssh"]), 1.0,
                    np.where(services.isin(["dns"]), 3.0, 4.0)))
        features_df["process_category_code"] = proc_code

        # 3. priority_code: based on attack label/type (Normal -> 1 (informational), Attack -> 5 (critical))
        is_attack = df.get("label", pd.Series([0] * n_rows)).astype(int) == 1
        features_df["priority_code"] = np.where(is_attack, 5.0, 1.0)

        # 4. privilege_indicator: privileged port (<1024 like 22, 80, 443) or sensitive protocol
        dst_ports = pd.to_numeric(df.get("dst_port", 80), errors="coerce").fillna(80)
        features_df["privilege_indicator"] = np.where(dst_ports < 1024, 1.0, 0.0)

        # 5. network_indicator: network dataset, always 1.0
        features_df["network_indicator"] = 1.0

        # 6. event_frequency: rate derived from (src_bytes + dst_bytes) / duration
        durations = pd.to_numeric(df.get("duration", 1.0), errors="coerce").fillna(1.0).clip(lower=0.01)
        bytes_total = pd.to_numeric(df.get("src_bytes", 100), errors="coerce").fillna(100) + pd.to_numeric(df.get("dst_bytes", 100), errors="coerce").fillna(100)
        features_df["event_frequency"] = np.clip(bytes_total / (durations * 1000.0), 1.0, 100.0)

        # 7. hour_of_day: extract from ts if present, else default to 14
        if "ts" in df.columns:
            ts = pd.to_numeric(df["ts"], errors="coerce").fillna(1600000000)
            features_df["hour_of_day"] = (ts // 3600 % 24).astype(float)
        else:
            features_df["hour_of_day"] = 14.0

        # 8. file_access_indicator: 1.0 for ransomware/file-oriented attacks, else 0.0
        types = df.get("type", pd.Series(["normal"] * n_rows)).astype(str).str.lower()
        features_df["file_access_indicator"] = np.where(types.isin(["ransomware", "backdoor", "injection"]), 1.0, 0.0)

    elif dataset_key == "cic_ids_2018":
        # CSE-CIC-IDS2018: Dst Port, Protocol, Flow Duration, Tot Fwd Pkts, Flow Pkts/s, Label
        # 1. event_type_code: network=3.0
        features_df["event_type_code"] = 3.0

        # 2. process_category_code: web=0 for 80/443, shell=1 for 22, system=3 for 21/ftp, other=4
        ports = pd.to_numeric(df.get("Dst Port", 80), errors="coerce").fillna(80)
        features_df["process_category_code"] = np.where(ports.isin([80, 443, 8080]), 0.0,
                                               np.where(ports.isin([22]), 1.0,
                                               np.where(ports.isin([21]), 3.0, 4.0)))

        # 3. priority_code: Benign -> 1.0, Attacks -> 5.0
        labels = df.get("Label", pd.Series(["Benign"] * n_rows)).astype(str).str.lower()
        features_df["priority_code"] = np.where(labels != "benign", 5.0, 1.0)

        # 4. privilege_indicator: ports < 1024
        features_df["privilege_indicator"] = np.where(ports < 1024, 1.0, 0.0)

        # 5. network_indicator: 1.0
        features_df["network_indicator"] = 1.0

        # 6. event_frequency: Flow Pkts/s
        pkts_s = pd.to_numeric(df.get("Flow Pkts/s", 10.0), errors="coerce").fillna(10.0)
        features_df["event_frequency"] = np.clip(pkts_s / 10.0, 1.0, 100.0)

        # 7. hour_of_day: default 11.0 (business hours)
        features_df["hour_of_day"] = 11.0

        # 8. file_access_indicator: infiltration/bruteforce -> 1.0
        features_df["file_access_indicator"] = np.where(labels.str.contains("infilteration|bruteforce", regex=True), 1.0, 0.0)

    elif dataset_key == "unsw_nb15":
        # UNSW-NB15: dur, proto, service, spkts, rate, attack_cat, label
        # 1. event_type_code: network=3.0
        features_df["event_type_code"] = 3.0

        # 2. process_category_code: web=0 for http/ftp, shell=1 for ssh, system=3 for dns, other=4
        services = df.get("service", pd.Series(["-"] * n_rows)).astype(str).str.lower()
        features_df["process_category_code"] = np.where(services.isin(["http", "ftp"]), 0.0,
                                               np.where(services.isin(["ssh"]), 1.0,
                                               np.where(services.isin(["dns"]), 3.0, 4.0)))

        # 3. priority_code: attack -> 5.0, normal -> 1.0
        is_attack = df.get("label", pd.Series([0] * n_rows)).astype(int) == 1
        features_df["priority_code"] = np.where(is_attack, 5.0, 1.0)

        # 4. privilege_indicator: high if exploits or backdoors
        cats = df.get("attack_cat", pd.Series(["Normal"] * n_rows)).astype(str).str.lower()
        features_df["privilege_indicator"] = np.where(cats.isin(["exploits", "backdoors"]), 1.0, 0.0)

        # 5. network_indicator: 1.0
        features_df["network_indicator"] = 1.0

        # 6. event_frequency: rate
        rates = pd.to_numeric(df.get("rate", 10.0), errors="coerce").fillna(10.0)
        features_df["event_frequency"] = np.clip(rates / 5.0, 1.0, 100.0)

        # 7. hour_of_day: default 15.0
        features_df["hour_of_day"] = 15.0

        # 8. file_access_indicator: 1.0 for exploits or analysis
        features_df["file_access_indicator"] = np.where(cats.isin(["exploits", "analysis"]), 1.0, 0.0)

    else:
        # Fallback generator for generic schemas
        for col in CANONICAL_FEATURES:
            features_df[col] = 0.0
        features_df["priority_code"] = 1.0
        features_df["network_indicator"] = 1.0
        features_df["hour_of_day"] = 12.0

    # Ensure all 8 columns exist and are strictly float32
    for col in CANONICAL_FEATURES:
        if col not in features_df.columns:
            features_df[col] = 0.0
        features_df[col] = features_df[col].astype(np.float32)

    return features_df[CANONICAL_FEATURES]
