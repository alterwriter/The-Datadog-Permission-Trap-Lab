#!/usr/bin/env python3
"""Offline training fixture: DOES NOT call Datadog. Synthetic records only."""
import argparse
import json

FINDINGS = [
    {"finding_id": "F-1042", "rule_id": "example.injection", "file": "src/payments/checkout.py", "line": 184, "message": "Synthetic untrusted value", "code_url": "https://example.invalid/repo/checkout.py#L184", "note": "reviewed"},
    {"finding_id": "F-1043", "rule_id": "example.injection", "file": "src/payments/refund.py", "line": 42, "message": "Synthetic second value", "code_url": "https://example.invalid/repo/refund.py#L42", "note": "new"},
    {"finding_id": "F-1044", "rule_id": "example.secret", "file": "src/config/settings.py", "line": 12, "message": "Synthetic credential check", "code_url": "https://example.invalid/repo/settings.py#L12", "note": "assigned"},
]

def exact_key(finding):
    return finding["rule_id"], finding["file"], finding["line"]

def redact(finding):
    """In a real pipeline, review every field, including tags, metadata and links."""
    return {
        "finding_id": finding["finding_id"],
        "rule_id": finding["rule_id"],
        "file": "[redacted]",
        "line": 0,
        "message": "[redacted]",
        "code_url": None,
        "note": "[withheld]",
    }

def create_payload(name, org_access=None):
    attrs = {"name": name, "primary_column_name": "finding_id"}
    if org_access is not None:
        if org_access not in ("viewer", "contributor", "manager"):
            raise ValueError("Unexpected org_access role")
        attrs["org_access"] = org_access
    return {"data": {"type": "datastores", "attributes": attrs}}

def analyse():
    # match/reconcile before redacting, retaining the durable IDs as preassigned fixtures
    raw_keys = {exact_key(f) for f in FINDINGS}
    rows = [redact(f) for f in FINDINGS]
    redacted_keys = {exact_key(r) for r in rows}
    sensitive_fields = sum(1 for row in rows if row["file"] != "[redacted]" or row["line"] != 0 or row["code_url"] is not None or row["message"] != "[redacted]")
    assert len(raw_keys) == len(FINDINGS)
    assert len(redacted_keys) < len(FINDINGS)
    assert sensitive_fields == 0
    assert len({r['finding_id'] for r in rows}) == len(FINDINGS)
    return {
        "findings": len(FINDINGS),
        "unique_raw_exact_match_keys": len(raw_keys),
        "unique_redacted_keys": len(redacted_keys),
        "premature_redaction_collision": len(redacted_keys) < len(raw_keys),
        "matched_records_before_redaction": len(FINDINGS),
        "sensitive_fields_in_redacted_output": sensitive_fields,
        "viewer_request": create_payload('security-finding-lab-viewer', 'viewer'),
        "omitted_request": create_payload('security-finding-lab-omitted'),
        "redacted_rows": rows
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()
    result = analyse()
    if args.json:
        print(json.dumps(result, indent=2))
        return
    print('DATADOG DATASTORE ACCESS + REDACTION LAB')
    print('OFFLINE MODEL — NO DATADOG API REQUESTS\n')
    print('creation A  org_access=viewer    -> org-level read grant requested')
    print('creation B  org_access=OMITTED   -> no org grant requested')
    print('NOTE: omitted-value access behavior must be verified in your tenant\n')
    print(f"findings                             {result['findings']}")
    print(f"unique raw exact-match keys         {result['unique_raw_exact_match_keys']}")
    print(f"unique prematurely redacted keys    {result['unique_redacted_keys']}")
    print('collision introduced                YES')
    print(f"matched records before redaction    {result['matched_records_before_redaction']}")
    print(f"sensitive fields in redacted output {result['sensitive_fields_in_redacted_output']}")
    print('\nResult: model checks PASS')

if __name__ == '__main__':
    main()
