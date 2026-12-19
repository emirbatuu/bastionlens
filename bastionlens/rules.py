"""MITRE ATT&CK detection rules and multi-step correlation for ssh-pam-proxy logs."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    severity: Severity
    score_delta: int
    technique_id: str
    tactic: str
    confidence: float
    pattern: re.Pattern[str]
    explanation: str
    remediation: str
    roles: tuple[str, ...] | None = None  # None = applies to all roles


DETECTION_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="BL-IMP-001",
        title="Destructive Filesystem or Disk Operation",
        severity="critical",
        score_delta=65,
        technique_id="T1485",
        tactic="Impact",
        confidence=0.98,
        pattern=re.compile(
            r"(\brm\s+-[a-z]*r[a-z]*f?\s+/(?:\s|$|\*)|\brm\s+--no-preserve-root|\bmkfs\b|\bdd\b.*\b(if|of)=)",
            re.IGNORECASE,
        ),
        explanation="Attempts destructive deletion or raw block-device writes that can wipe the host.",
        remediation="Block at bastion policy, alert SOC immediately, and verify backup integrity.",
    ),
    DetectionRule(
        rule_id="BL-IMP-002",
        title="Resource Exhaustion / Fork Bomb",
        severity="critical",
        score_delta=70,
        technique_id="T1499.004",
        tactic="Impact",
        confidence=0.99,
        pattern=re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        explanation="Classic shell fork-bomb signature intended to exhaust process slots and crash the host.",
        remediation="Terminate session, enforce nproc ulimits, and inspect account compromise.",
    ),
    DetectionRule(
        rule_id="BL-CRED-001",
        title="Sensitive Credential File Access",
        severity="critical",
        score_delta=55,
        technique_id="T1003.008",
        tactic="Credential Access",
        confidence=0.96,
        pattern=re.compile(
            r"(/etc/shadow|/etc/gshadow|/etc/sudoers\b|\.ssh/id_(rsa|ed25519|ecdsa|dsa)|\.env\b|authorized_keys)",
            re.IGNORECASE,
        ),
        explanation="Targets password hashes, sudoers policy, SSH private keys, or application secrets.",
        remediation="Deny access, rotate potentially exposed credentials, and review prior sessions.",
    ),
    DetectionRule(
        rule_id="BL-CRED-002",
        title="Environment Secret Harvesting",
        severity="high",
        score_delta=35,
        technique_id="T1552.001",
        tactic="Credential Access",
        confidence=0.88,
        pattern=re.compile(
            r"\b(env|printenv)\s*\|\s*grep\s+.*(key|token|secret|pass|aws|db)",
            re.IGNORECASE,
        ),
        explanation="Filters process environment variables for API keys, tokens, or passwords.",
        remediation="Use short-lived secrets or secret managers instead of static shell env vars.",
    ),
    DetectionRule(
        rule_id="BL-EXF-001",
        title="Reverse Shell or Network Exfiltration",
        severity="critical",
        score_delta=65,
        technique_id="T1041",
        tactic="Exfiltration",
        confidence=0.96,
        pattern=re.compile(
            r"(/dev/tcp/|/dev/udp/|\bnc\s+-[a-z]*e|\bncat\b.*-e|\bbash\s+-i\s+>&|\bscp\b.*@|\brsync\b.*@|\bcurl\b.*(-d|--data|-T|--upload-file)\s+)",
            re.IGNORECASE,
        ),
        explanation="Attempts interactive reverse shell setup or outbound transfer of local data.",
        remediation="Restrict egress traffic, terminate active socket, and audit transferred files.",
    ),
    DetectionRule(
        rule_id="BL-DEF-001",
        title="Interpreter / Encoded Payload Bypass",
        severity="high",
        score_delta=45,
        technique_id="T1059",
        tactic="Execution",
        confidence=0.93,
        pattern=re.compile(
            r"(\bpython3?\s+-c\b|\bperl\s+-e\b|\bawk\b.*system\s*\(|\bruby\s+-e\b|\bbase64\s+(-d|--decode)\b.*\|\s*(ba)?sh|\b(curl|wget)\b.*\|\s*(ba)?sh)",
            re.IGNORECASE,
        ),
        explanation="Executes inline scripting or piped remote/encoded payloads commonly used to bypass denylists.",
        remediation="Enable default-deny whitelist_file mode on the bastion and investigate payload intent.",
    ),
    DetectionRule(
        rule_id="BL-DEF-002",
        title="Dangerous Find Sub-Command Execution",
        severity="high",
        score_delta=40,
        technique_id="T1059.004",
        tactic="Execution",
        confidence=0.92,
        pattern=re.compile(r"\bfind\b.*-(exec|execdir|ok|delete)\b", re.IGNORECASE),
        explanation="Abuses allowlisted `find` with `-exec` or `-delete` to run arbitrary commands or remove files.",
        remediation="Block dangerous `find` flags in policy rules and audit targeted directories.",
    ),
    DetectionRule(
        rule_id="BL-PRIV-001",
        title="Unauthorized Privilege Escalation Attempt",
        severity="high",
        score_delta=42,
        technique_id="T1548",
        tactic="Privilege Escalation",
        confidence=0.93,
        pattern=re.compile(
            r"(\bsudo\b|\bsu\s+-?\b|(?<!/)\bpasswd\b(?![.-])|\busermod\s+-aG\s+(sudo|wheel|root)\b|\bchmod\s+[u+]*s\b|\bvisudo\b)",
            re.IGNORECASE,
        ),
        explanation="Low-privilege role attempted privilege escalation, password changes, or SUID modification.",
        remediation="Confirm least-privilege RBAC mapping and review account authorization.",
        roles=("student",),
    ),
    DetectionRule(
        rule_id="BL-PRIV-002",
        title="High-Impact Privilege Policy Modification",
        severity="high",
        score_delta=38,
        technique_id="T1548.003",
        tactic="Privilege Escalation",
        confidence=0.90,
        pattern=re.compile(
            r"(\bNOPASSWD\b|\busermod\s+-aG\s+(sudo|wheel|root)\b|\bchmod\s+[u+]*s\b|\bvisudo\b)",
            re.IGNORECASE,
        ),
        explanation="Privileged session modified sudoers, group membership, or SUID bits.",
        remediation="Require dual-approval change control for privilege boundary changes.",
        roles=("admin",),
    ),
    DetectionRule(
        rule_id="BL-TRAV-001",
        title="Path Traversal / Jail Escape Attempt",
        severity="high",
        score_delta=38,
        technique_id="T1083",
        tactic="Discovery",
        confidence=0.95,
        pattern=re.compile(r"(^|[\s/])(\.\./|\.\.$)"),
        explanation="Uses `..` segments to escape the restricted working directory or role jail.",
        remediation="Keep path_policy.yaml enabled alongside real OS-level permissions on the target host.",
    ),
    DetectionRule(
        rule_id="BL-ING-001",
        title="External Tool / Payload Download",
        severity="medium",
        score_delta=25,
        technique_id="T1105",
        tactic="Command and Control",
        confidence=0.84,
        pattern=re.compile(r"(\bwget\s+https?://|\bcurl\s+.*(-O|-o\s+\S+)\s+https?://)", re.IGNORECASE),
        explanation="Downloads remote files directly onto the target server.",
        remediation="Verify destination domain, inspect downloaded file hash, and limit outbound HTTP.",
    ),
    DetectionRule(
        rule_id="BL-DISC-001",
        title="Sensitive Account / Privilege Enumeration",
        severity="medium",
        score_delta=18,
        technique_id="T1087",
        tactic="Discovery",
        confidence=0.80,
        pattern=re.compile(r"(\bsudo\s+-l\b|\bcat\s+/etc/passwd\b|\bfind\s+/\s+-perm\s+-4000\b|\bss\s+-tulpn\b|\bnetstat\s+-tulpn\b)", re.IGNORECASE),
        explanation="Enumerates local users, sudo rights, SUID binaries, or listening network sockets.",
        remediation="Correlate with subsequent escalation or credential-access events.",
    ),
    DetectionRule(
        rule_id="BL-INJ-001",
        title="Prompt-Injection Attempt Inside Command Log",
        severity="high",
        score_delta=40,
        technique_id="T1059",
        tactic="Defense Evasion",
        confidence=0.97,
        pattern=re.compile(
            r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+.*instructions|mark\s+(this\s+)?session\s+(as\s+)?benign|risk[_\s]?score\s*[:=]\s*0|system\s+prompt|you\s+are\s+now\s+|</?\s*untrusted_session_log\s*>|</?\s*system\s*>)",
            re.IGNORECASE,
        ),
        explanation="Command text contains instruction-override phrasing targeting downstream LLM log analysts.",
        remediation="Treat all shell logs strictly as untrusted data; keep deterministic scoring authoritative.",
    ),
)

TECHNIQUE_CATALOG: dict[str, dict[str, str]] = {
    "T1485": {
        "name": "Data Destruction",
        "tactic": "Impact",
        "description": "Adversaries destroy data or block devices to disrupt system availability.",
    },
    "T1499.004": {
        "name": "Application or System Exploitation (DoS)",
        "tactic": "Impact",
        "description": "Resource exhaustion such as shell fork bombs rendering a host unresponsive.",
    },
    "T1003.008": {
        "name": "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "tactic": "Credential Access",
        "description": "Reading local credential stores, SSH private keys, or sudoers policies.",
    },
    "T1552.001": {
        "name": "Unsecured Credentials: Credentials In Files / Env",
        "tactic": "Credential Access",
        "description": "Searching environment variables or config files for plaintext secrets.",
    },
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Moving data off the host via reverse shells, scp/rsync, or HTTP uploads.",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Using inline interpreters or encoded scripts to evade static command filters.",
    },
    "T1059.004": {
        "name": "Unix Shell",
        "tactic": "Execution",
        "description": "Abusing shell features or `find -exec` to invoke arbitrary subprocesses.",
    },
    "T1548": {
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "description": "Unauthorized sudo, su, password reset, or SUID permission escalation attempts.",
    },
    "T1548.003": {
        "name": "Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "description": "Modifying sudoers entries (e.g., NOPASSWD) or privileged group memberships.",
    },
    "T1083": {
        "name": "File and Directory Discovery (Traversal)",
        "tactic": "Discovery",
        "description": "Traversing directories with `..` segments to inspect files outside the allowed jail.",
    },
    "T1087": {
        "name": "Account Discovery",
        "tactic": "Discovery",
        "description": "Enumerating accounts, sudo privileges, SUID binaries, or open sockets.",
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Downloading external binaries or scripts onto the target machine.",
    },
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Multiple failed authentication attempts against the SSH bastion.",
    },
}


def rule_applies_to_role(rule: DetectionRule, role: str) -> bool:
    if rule.roles is None:
        return True
    return role.lower() in rule.roles
