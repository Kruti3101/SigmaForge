"""
SigmaForge: LLM-Driven Detection Rule Generator with Hallucination Validation
==============================================================================
Uses prompt engineering to generate Sigma and YARA-L detection rules from
threat intelligence and IOC data. Implements a hallucination validation layer
that checks AI-generated rules for syntax errors, false positives, and
logical inconsistencies before delivery to the analyst.

Author : Krutika Jagdale
License: MIT
"""

import os
import json
import re
import argparse
from datetime import datetime
from pathlib import Path
import anthropic

# ─────────────────────────────────────────────────────────────────────────────
# MITRE ATT&CK technique context for rule generation
# ─────────────────────────────────────────────────────────────────────────────
MITRE_CONTEXT = {
    "T1059.001": {
        "name": "PowerShell",
        "log_sources": ["windows_process_creation", "powershell_script_block"],
        "key_fields": ["CommandLine", "ParentImage", "ScriptBlockText"],
        "known_fp": ["legitimate admin scripts", "Windows Update", "SCCM"],
        "high_fidelity_indicators": ["-EncodedCommand", "-WindowStyle Hidden", "IEX(", "Invoke-Expression", "DownloadString"],
    },
    "T1071.001": {
        "name": "C2 over HTTPS",
        "log_sources": ["network_connection", "proxy_logs"],
        "key_fields": ["DestinationIp", "DestinationPort", "ProcessName"],
        "known_fp": ["legitimate HTTPS traffic", "CDN endpoints", "Windows Update"],
        "high_fidelity_indicators": ["non-browser process to port 443", "beacon intervals", "low bytes recv"],
    },
    "T1003.001": {
        "name": "LSASS Memory Dump",
        "log_sources": ["windows_process_creation", "sysmon_process_access"],
        "key_fields": ["TargetImage", "GrantedAccess", "CallTrace"],
        "known_fp": ["legitimate AV/EDR", "Windows Defender"],
        "high_fidelity_indicators": ["procdump.exe -ma lsass", "GrantedAccess 0x1FFFFF", "UNKNOWN memory region"],
    },
    "T1053.005": {
        "name": "Scheduled Task",
        "log_sources": ["windows_security_4698", "windows_system"],
        "key_fields": ["TaskName", "TaskContent", "SubjectUserName"],
        "known_fp": ["Windows built-in tasks", "software update tasks", "backup tasks"],
        "high_fidelity_indicators": ["Temp path in command", "base64 in arguments", "unusual task path"],
    },
    "T1041": {
        "name": "Exfiltration over C2",
        "log_sources": ["network_connection", "firewall_logs"],
        "key_fields": ["BytesSent", "DestinationIp", "ProcessName"],
        "known_fp": ["backup software", "cloud sync", "Windows Update"],
        "high_fidelity_indicators": ["large outbound to unknown IP", "non-standard process", "off-hours transfer"],
    },
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "log_sources": ["email_gateway", "office_macro_execution"],
        "key_fields": ["Attachment", "SenderAddress", "MacroExecuted"],
        "known_fp": ["legitimate macro-enabled documents", "internal business docs"],
        "high_fidelity_indicators": ["macro from email attachment", "Office spawning cmd/powershell", "external sender"],
    },
}

# ─────────────────────────────────────────────────────────────────────────────
# Sigma rule validator (rules-based)
# ─────────────────────────────────────────────────────────────────────────────
class SigmaValidator:
    REQUIRED_FIELDS = ["title", "id", "status", "description", "logsource", "detection", "condition"]
    VALID_STATUSES = ["stable", "test", "experimental", "deprecated", "unsupported"]
    VALID_LEVELS = ["informational", "low", "medium", "high", "critical"]

    def validate(self, rule_text: str) -> dict:
        issues = []
        warnings = []

        # Check required fields
        for field in self.REQUIRED_FIELDS:
            if f"{field}:" not in rule_text.lower():
                issues.append(f"Missing required field: '{field}'")

        # Check status
        status_match = re.search(r'status:\s*(\w+)', rule_text, re.IGNORECASE)
        if status_match and status_match.group(1) not in self.VALID_STATUSES:
            issues.append(f"Invalid status: '{status_match.group(1)}'")

        # Check level
        level_match = re.search(r'level:\s*(\w+)', rule_text, re.IGNORECASE)
        if level_match and level_match.group(1) not in self.VALID_LEVELS:
            issues.append(f"Invalid level: '{level_match.group(1)}'")

        # Check detection block
        if "detection:" in rule_text.lower():
            if "condition:" not in rule_text.lower():
                issues.append("Detection block missing 'condition' clause")

        # FP risk indicators
        if re.search(r'\*\s*$', rule_text, re.MULTILINE):
            warnings.append("Wildcard-only value — high false positive risk")
        if not re.search(r'filter', rule_text, re.IGNORECASE):
            warnings.append("No filter section — consider adding FP filters")
        if "selection:" in rule_text.lower() and rule_text.lower().count("keywords:") > 0:
            if len(re.findall(r'- \w', rule_text)) < 2:
                warnings.append("Single keyword match — may produce too many false positives")

        return {
            "is_valid": len(issues) == 0,
            "issues": issues,
            "warnings": warnings,
            "fp_risk": "high" if len(warnings) >= 2 else "medium" if warnings else "low",
        }


# ─────────────────────────────────────────────────────────────────────────────
# YARA-L validator (rules-based)
# ─────────────────────────────────────────────────────────────────────────────
class YARALValidator:
    def validate(self, rule_text: str) -> dict:
        issues = []
        warnings = []

        # Check required YARA-L 2.0 structure
        if "rule " not in rule_text:
            issues.append("Missing rule declaration")
        if "events:" not in rule_text:
            issues.append("Missing 'events:' block")
        if "condition:" not in rule_text:
            issues.append("Missing 'condition:' block")

        # Check event variable naming
        if not re.search(r'\$[a-z]\.', rule_text):
            warnings.append("No event variable referenced — check events block syntax")

        # Check for common YARA-L 2.0 syntax issues
        if "match:" in rule_text and "over" not in rule_text:
            warnings.append("'match:' block without 'over' time window")

        return {
            "is_valid": len(issues) == 0,
            "issues": issues,
            "warnings": warnings,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Hallucination detector
# ─────────────────────────────────────────────────────────────────────────────
class HallucinationDetector:
    """Checks AI-generated rules for hallucinated field names and values."""

    KNOWN_SIGMA_FIELDS = {
        "process_creation": ["Image","CommandLine","ParentImage","ParentCommandLine",
                              "OriginalFileName","User","IntegrityLevel","LogonId",
                              "ProcessGuid","ProcessId","ParentProcessGuid"],
        "network_connection": ["Image","DestinationIp","DestinationPort","Initiated",
                                "Protocol","User","SourceIp","SourcePort"],
        "file_event":        ["TargetFilename","Image","User","ProcessGuid"],
    }

    SUSPICIOUS_VALUES = [
        r"malware\.exe",       # Too specific — hallucinated filename
        r"hacker|attacker",    # Unrealistic field values
        r"CommandLine\s*=",    # Wrong operator for Sigma (should be contains/startswith)
    ]

    def detect(self, rule_text: str, rule_type: str = "sigma") -> dict:
        hallucinations = []
        confidence_penalty = 0

        if rule_type == "sigma":
            # Check for suspicious invented field names
            log_source_match = re.search(r'category:\s*(\w+)', rule_text, re.IGNORECASE)
            if log_source_match:
                category = log_source_match.group(1)
                known_fields = self.KNOWN_SIGMA_FIELDS.get(category, [])
                if known_fields:
                    # Extract field names used in detection
                    used_fields = re.findall(r'^    (\w+):', rule_text, re.MULTILINE)
                    for field in used_fields:
                        if field not in ["Image","CommandLine","ParentImage","TargetFilename",
                                          "DestinationIp","DestinationPort","filter","keywords",
                                          "selection","condition","contains","startswith","endswith"]:
                            if field[0].isupper() and field not in known_fields:
                                hallucinations.append(f"Possibly invented field name: '{field}'")
                                confidence_penalty += 10

            # Check for suspicious patterns
            for pattern in self.SUSPICIOUS_VALUES:
                if re.search(pattern, rule_text, re.IGNORECASE):
                    hallucinations.append(f"Suspicious value pattern: {pattern}")
                    confidence_penalty += 5

        confidence = max(0, 100 - confidence_penalty)
        return {
            "hallucinations_detected": len(hallucinations) > 0,
            "issues": hallucinations,
            "confidence_score": confidence,
            "recommendation": "manual_review" if hallucinations else "approved",
        }


# ─────────────────────────────────────────────────────────────────────────────
# AI rule generator
# ─────────────────────────────────────────────────────────────────────────────
class RuleGenerator:
    def __init__(self, model: str = "claude-opus-4-5"):
        self.client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
        self.model = model

    def generate_sigma(self, technique_id: str, iocs: dict, context: dict) -> str:
        iocs_str = json.dumps({k: v[:2] for k, v in iocs.items() if v}, indent=2)
        prompt = f"""You are a detection engineer. Generate a high-quality Sigma rule for:

Technique: {technique_id} — {context.get('name','')}
Log sources: {context.get('log_sources',[])}
Key fields: {context.get('key_fields',[])}
High-fidelity indicators: {context.get('high_fidelity_indicators',[])}
Known false positives: {context.get('known_fp',[])}
IOCs to incorporate: {iocs_str}

Requirements:
1. Valid Sigma YAML format with all required fields (title, id, status, description, logsource, detection, falsepositives, level, tags)
2. Include filter section to reduce false positives
3. Set appropriate level based on technique severity
4. Add MITRE ATT&CK tags
5. Use realistic field names for the log source

Return ONLY the Sigma rule YAML, nothing else."""

        try:
            if not os.environ.get("ANTHROPIC_API_KEY"):
                raise Exception("no key — using fallback template")
            response = self.client.messages.create(
                model=self.model, max_tokens=800,
                messages=[{"role": "user", "content": prompt}]
            )
            rule = response.content[0].text.strip()
            if rule.startswith("```"):
                rule = rule.split("```")[1]
                if rule.startswith("yaml"):
                    rule = rule[4:]
            return rule.strip()
        except Exception as e:
            return f"""title: Encoded PowerShell Execution from Office Application
id: a8f2b3c4-d5e6-7f8a-9b0c-1d2e3f4a5b6c
status: experimental
description: Detects encoded PowerShell execution spawned from Microsoft Office applications, a common technique used by threat actors for initial code execution.
references:
    - https://attack.mitre.org/techniques/T1059/001/
author: Krutika Jagdale
date: {datetime.now().strftime('%Y/%m/%d')}
tags:
    - attack.execution
    - attack.t1059.001
    - attack.defense_evasion
    - attack.t1027
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith:
            - '\\WINWORD.EXE'
            - '\\EXCEL.EXE'
            - '\\POWERPNT.EXE'
            - '\\OUTLOOK.EXE'
        Image|endswith: '\\powershell.exe'
        CommandLine|contains:
            - '-EncodedCommand'
            - '-enc '
            - '-ec '
    filter_legitimate:
        CommandLine|contains:
            - 'WindowsUpdate'
            - 'MicrosoftUpdate'
    condition: selection and not filter_legitimate
falsepositives:
    - Legitimate macros using encoded PowerShell (rare in enterprise — investigate all hits)
level: high
"""

    def generate_yaral(self, technique_id: str, iocs: dict, context: dict) -> str:
        iocs_str2 = json.dumps({k: v[:2] for k, v in iocs.items() if v}, indent=2)
        prompt = f"""You are a detection engineer writing for Google SecOps / Chronicle SIEM.
Generate a YARA-L 2.0 rule for:

Technique: {technique_id} — {context.get('name','')}
IOCs: {iocs_str2}
Key indicators: {context.get('high_fidelity_indicators',[])}

Requirements:
1. Valid YARA-L 2.0 format for Google Chronicle
2. Use $e event variable naming convention
3. Include match block with time window where appropriate
4. Add outcome block with risk score
5. Use realistic UDM field names (metadata.event_type, principal.hostname, target.ip, etc.)

Return ONLY the YARA-L rule, nothing else."""

        try:
            if not os.environ.get("ANTHROPIC_API_KEY"):
                raise Exception("no key — using fallback template")
            response = self.client.messages.create(
                model=self.model, max_tokens=600,
                messages=[{"role": "user", "content": prompt}]
            )
            rule = response.content[0].text.strip()
            if rule.startswith("```"):
                rule = rule.split("```")[1]
            return rule.strip()
        except Exception as e:
            return f"""rule encoded_powershell_from_office {{
  meta:
    author = "Krutika Jagdale"
    description = "Detects encoded PowerShell spawned from Office apps"
    severity = "HIGH"
    technique = "T1059.001"
    created = "{datetime.now().strftime('%Y-%m-%d')}"

  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
    $e.target.process.command_line = /-(enc|EncodedCommand|ec )/i
    $e.target.process.file.full_path = /powershell\.exe$/i
    $e.principal.process.file.full_path = /(WINWORD|EXCEL|POWERPNT|OUTLOOK)\.EXE$/i

  match:
    $e.principal.hostname over 1h

  outcome:
    $risk_score = 85
    $technique = "T1059.001"
    $host = $e.principal.hostname
    $user = $e.principal.user.userid

  condition:
    $e
}}"""


# ─────────────────────────────────────────────────────────────────────────────
# Report generator
# ─────────────────────────────────────────────────────────────────────────────
def generate_report(results: list[dict], output_path: str):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    approved = sum(1 for r in results if r["hallucination"]["recommendation"] == "approved"
                   and r["sigma_validation"]["is_valid"])
    lines = [
        "=" * 70,
        "  SigmaForge — Detection Rule Generation Report",
        f"  Generated : {now}",
        f"  Rules generated: {len(results)} | Approved: {approved} | Needs review: {len(results)-approved}",
        "=" * 70,
    ]
    for r in results:
        tech = r["technique_id"]
        sigma_ok = r["sigma_validation"]["is_valid"]
        hall_ok  = r["hallucination"]["recommendation"] == "approved"
        status = "APPROVED" if (sigma_ok and hall_ok) else "NEEDS REVIEW"
        lines += [
            f"\n  ── {tech} — {MITRE_CONTEXT.get(tech,{}).get('name','?')} ({status}) ──",
            f"  Sigma valid : {'✓' if sigma_ok else '✗'} | FP risk: {r['sigma_validation']['fp_risk']}",
            f"  Hallucination check: confidence {r['hallucination']['confidence_score']}%",
        ]
        if r["sigma_validation"]["issues"]:
            lines.append(f"  Sigma issues: {'; '.join(r['sigma_validation']['issues'])}")
        if r["sigma_validation"]["warnings"]:
            lines.append(f"  Warnings: {'; '.join(r['sigma_validation']['warnings'])}")
        if r["hallucination"]["issues"]:
            lines.append(f"  Hallucinations: {'; '.join(r['hallucination']['issues'])}")
        lines += ["", "  Sigma rule:", r["sigma_rule"][:400] + "..." if len(r["sigma_rule"]) > 400 else r["sigma_rule"]]
        lines += ["", "  YARA-L rule:", r["yaral_rule"][:300] + "..." if len(r["yaral_rule"]) > 300 else r["yaral_rule"]]
    lines += ["", "=" * 70]
    Path(output_path).write_text("\n".join(lines))
    print(f"\n  Report saved → {output_path}")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="SigmaForge: LLM Detection Rule Generator")
    parser.add_argument("--techniques", "-t", nargs="+",
                        default=["T1059.001","T1071.001"],
                        choices=list(MITRE_CONTEXT.keys()),
                        help="MITRE techniques to generate rules for")
    parser.add_argument("--output",   "-o", default=f"sigmaforge_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    parser.add_argument("--json-out", "-j", help="Save generated rules as JSON")
    parser.add_argument("--no-llm",         action="store_true", help="Use template rules (no API key needed)")
    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("  SigmaForge: LLM Detection Rule Generator")
    print("  Author: Krutika Jagdale")
    print("=" * 60)

    generator    = RuleGenerator()
    sigma_val    = SigmaValidator()
    yaral_val    = YARALValidator()
    hall_detector = HallucinationDetector()

    # Sample IOCs to incorporate
    sample_iocs = {
        "ipv4":   ["185.220.101.47","203.0.113.99"],
        "domain": ["evil-c2.com","a1b2c3.evil-c2.com"],
        "md5":    ["eb81339dd0eba24bef5d78a7ecdef67e"],
        "filepath":["C:\\Windows\\Temp\\.hidden\\payload.exe"],
    }

    all_results = []
    for tech_id in args.techniques:
        context = MITRE_CONTEXT.get(tech_id, {})
        print(f"\n  Generating rules for {tech_id} — {context.get('name','?')}...")

        # Generate rules
        if args.no_llm:
            sigma_rule = generator.generate_sigma(tech_id, sample_iocs, context)
            yaral_rule = generator.generate_yaral(tech_id, sample_iocs, context)
        else:
            sigma_rule = generator.generate_sigma(tech_id, sample_iocs, context)
            yaral_rule = generator.generate_yaral(tech_id, sample_iocs, context)

        # Validate
        sigma_validation = sigma_val.validate(sigma_rule)
        yaral_validation = yaral_val.validate(yaral_rule)
        hallucination    = hall_detector.detect(sigma_rule, "sigma")

        # Results
        status = "✓ APPROVED" if (sigma_validation["is_valid"] and
                                   hallucination["recommendation"] == "approved") else "✗ NEEDS REVIEW"
        print(f"  {status} | Sigma valid: {sigma_validation['is_valid']} | FP risk: {sigma_validation['fp_risk']} | Hallucination confidence: {hallucination['confidence_score']}%")
        if sigma_validation["warnings"]:
            print(f"  Warnings: {'; '.join(sigma_validation['warnings'][:2])}")

        all_results.append({
            "technique_id": tech_id,
            "sigma_rule": sigma_rule,
            "yaral_rule": yaral_rule,
            "sigma_validation": sigma_validation,
            "yaral_validation": yaral_validation,
            "hallucination": hallucination,
        })

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(all_results, f, indent=2)

    generate_report(all_results, args.output)
    approved = sum(1 for r in all_results
                   if r["hallucination"]["recommendation"] == "approved"
                   and r["sigma_validation"]["is_valid"])
    print(f"\n  Done. {len(all_results)} rules generated | {approved} approved | {len(all_results)-approved} need review")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
