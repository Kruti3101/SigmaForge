# SigmaForge: LLM-Driven Detection Rule Generator with Hallucination Validation

> Uses prompt engineering to generate Sigma and YARA-L 2.0 detection rules from threat intelligence and IOC data. Validates AI-generated rules for syntax errors, false positive risk, and hallucinated field names before delivery.

## Pipeline
```
IOCs + MITRE Technique
        ↓
  LLM Rule Generator (Sigma + YARA-L 2.0)
        ↓
  Sigma Validator (required fields, FP risk)
        ↓
  Hallucination Detector (invented fields, suspicious values)
        ↓
  APPROVED / NEEDS REVIEW
```

## Requirements
```bash
pip install anthropic
export ANTHROPIC_API_KEY="your-key"  # optional
```

## Usage
```bash
python sigmaforge.py --no-llm                          # template rules, no key
python sigmaforge.py                                   # LLM-generated rules
python sigmaforge.py --techniques T1059.001 T1071.001  # specific techniques
python sigmaforge.py --json-out rules.json             # export all rules
```

## Supported Techniques
T1059.001 · T1071.001 · T1003.001 · T1053.005 · T1041 · T1566.001

## Author
**Krutika Jagdale** | M.S. Cybersecurity, University of Colorado Denver
[GitHub](https://github.com/Kruti3101) | License: MIT
