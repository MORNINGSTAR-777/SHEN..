"""SHEN MITRE ATT&CK Threat Intelligence Catalogue.

Provides a versioned, curated local knowledge base of Enterprise MITRE ATT&CK techniques
tailored to multi-cloud container, host, and network runtime threat scenarios.
Preserves official technique identifiers, tactic classifications, and evidence-based
mapping heuristics without requiring runtime external API keys.
"""
from __future__ import annotations
from typing import Any, Optional

CATALOGUE_VERSION = "MITRE ATT&CK Enterprise v14.1 (Container & Cloud Matrix)"

# Curated catalogue of authentic MITRE ATT&CK techniques relevant to Kubernetes & Multi-Cloud
MITRE_ATTACK_CATALOGUE: dict[str, dict[str, Any]] = {
    # --- Initial Access ---
    "T1190": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "Adversaries may attempt to exploit weaknesses in external-facing services or container ingress to gain initial unauthorized access.",
        "url": "https://attack.mitre.org/techniques/T1190/",
        "platforms": ["Containers", "IaaS", "Linux"],
        "default_severity": "high",
    },
    "T1078": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "Adversaries may steal and use credentials of existing cloud service accounts, Kubernetes tokens, or administrative accounts.",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "platforms": ["Containers", "Cloud", "Linux"],
        "default_severity": "high",
    },

    # --- Execution ---
    "T1059.004": {
        "technique_id": "T1059.004",
        "technique_name": "Command and Scripting Interpreter: Unix Shell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may execute commands through interactive Unix shells (bash, sh, zsh) spawned inside application containers or cloud compute workloads.",
        "url": "https://attack.mitre.org/techniques/T1059/004/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "critical",
    },
    "T1609": {
        "technique_id": "T1609",
        "technique_name": "Container Administration Command",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may execute container administration commands (e.g. via kubelet or runtime engine exec APIs) to run arbitrary binaries in a live container.",
        "url": "https://attack.mitre.org/techniques/T1609/",
        "platforms": ["Containers"],
        "default_severity": "high",
    },
    "T1059.006": {
        "technique_id": "T1059.006",
        "technique_name": "Command and Scripting Interpreter: Python",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may execute malicious payloads or reverse shells through interactive Python interpreters or custom scripts.",
        "url": "https://attack.mitre.org/techniques/T1059/006/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "medium",
    },

    # --- Persistence ---
    "T1053.003": {
        "technique_id": "T1053.003",
        "technique_name": "Scheduled Task/Job: Cron",
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "description": "Adversaries may abuse task scheduling systems such as cron to execute malicious programs at recurring intervals or upon system reboot.",
        "url": "https://attack.mitre.org/techniques/T1053/003/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "medium",
    },

    # --- Privilege Escalation ---
    "T1548.001": {
        "technique_id": "T1548.001",
        "technique_name": "Abuse Elevation Control Mechanism: Setuid and Setgid",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "description": "Adversaries may execute binaries with setuid/setgid bits enabled to perform actions with elevated root privileges.",
        "url": "https://attack.mitre.org/techniques/T1548/001/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "critical",
    },
    "T1548.003": {
        "technique_id": "T1548.003",
        "technique_name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "description": "Adversaries may execute commands through sudo to escalate permissions without requiring interactive password prompts.",
        "url": "https://attack.mitre.org/techniques/T1548/003/",
        "platforms": ["Linux"],
        "default_severity": "high",
    },
    "T1068": {
        "technique_id": "T1068",
        "technique_name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "description": "Adversaries may exploit container breakout vulnerabilities or kernel flaws to escape unprivileged namespaces.",
        "url": "https://attack.mitre.org/techniques/T1068/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "critical",
    },

    # --- Defense Evasion ---
    "T1562.001": {
        "technique_id": "T1562.001",
        "technique_name": "Impair Defenses: Disable or Modify Tools",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Adversaries may attempt to disable, terminate or tamper with local runtime security agents, eBPF probes, or audit loggers.",
        "url": "https://attack.mitre.org/techniques/T1562/001/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "critical",
    },
    "T1070.004": {
        "technique_id": "T1070.004",
        "technique_name": "Indicator Removal: File Deletion",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Adversaries may delete temporary binaries, payload scripts, or application logs to erase evidence of execution.",
        "url": "https://attack.mitre.org/techniques/T1070/004/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "medium",
    },

    # --- Credential Access ---
    "T1003.008": {
        "technique_id": "T1003.008",
        "technique_name": "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Adversaries may access or read /etc/passwd and /etc/shadow or container volume secrets to extract password hashes and user identities.",
        "url": "https://attack.mitre.org/techniques/T1003/008/",
        "platforms": ["Linux"],
        "default_severity": "critical",
    },
    "T1552.001": {
        "technique_id": "T1552.001",
        "technique_name": "Unsecured Credentials: Credentials in Files",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Adversaries may search for private keys, AWS credentials (~/.aws/credentials), kubeconfigs, or database connection strings in files.",
        "url": "https://attack.mitre.org/techniques/T1552/001/",
        "platforms": ["Linux", "Cloud", "Containers"],
        "default_severity": "high",
    },

    # --- Discovery ---
    "T1046": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Adversaries may attempt to scan container subnetworks, internal IP ranges or service endpoints to locate databases and exposed API ports.",
        "url": "https://attack.mitre.org/techniques/T1046/",
        "platforms": ["Containers", "IaaS", "Linux"],
        "default_severity": "medium",
    },
    "T1082": {
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Adversaries may query system architecture, OS version, container cgroups, or kernel release details to assess exploitation potential.",
        "url": "https://attack.mitre.org/techniques/T1082/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "low",
    },

    # --- Lateral Movement ---
    "T1021.004": {
        "technique_id": "T1021.004",
        "technique_name": "Remote Services: SSH",
        "tactic": "Lateral Movement",
        "tactic_id": "TA0008",
        "description": "Adversaries may use stolen SSH keys or credentials to pivot from one compromised container or cloud VM to another.",
        "url": "https://attack.mitre.org/techniques/T1021/004/",
        "platforms": ["Linux", "IaaS"],
        "default_severity": "high",
    },

    # --- Command and Control ---
    "T1071.001": {
        "technique_id": "T1071.001",
        "technique_name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may communicate with external command and control (C2) servers using standard HTTP/HTTPS protocols to blend in with legitimate outbound web traffic.",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "high",
    },
    "T1571": {
        "technique_id": "T1571",
        "technique_name": "Non-Standard Port",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may communicate with C2 servers over unusual or non-standard ports (such as 4444, 8888, 1337) to bypass default egress filtering.",
        "url": "https://attack.mitre.org/techniques/T1571/",
        "platforms": ["Linux", "Containers"],
        "default_severity": "critical",
    },

    # --- Impact ---
    "T1496": {
        "technique_id": "T1496",
        "technique_name": "Resource Hijacking",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "description": "Adversaries may leverage compute cycles in container clusters or cloud instances to mine cryptocurrencies (e.g. xmrig) without authorization.",
        "url": "https://attack.mitre.org/techniques/T1496/",
        "platforms": ["Containers", "IaaS", "Linux"],
        "default_severity": "critical",
    },
}

ALL_TACTICS = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Command and Control",
    "Impact",
]


def get_catalogue_summary() -> dict[str, Any]:
    """Return summary metadata and tactic technique counts."""
    tactic_counts: dict[str, int] = {tactic: 0 for tactic in ALL_TACTICS}
    for tech in MITRE_ATTACK_CATALOGUE.values():
        t = tech.get("tactic", "Unknown")
        if t in tactic_counts:
            tactic_counts[t] += 1
        else:
            tactic_counts[t] = 1

    return {
        "version": CATALOGUE_VERSION,
        "total_techniques": len(MITRE_ATTACK_CATALOGUE),
        "total_tactics": len(ALL_TACTICS),
        "tactics": ALL_TACTICS,
        "techniques_per_tactic": tactic_counts,
    }


def get_technique_by_id(technique_id: str) -> Optional[dict[str, Any]]:
    return MITRE_ATTACK_CATALOGUE.get(technique_id)
