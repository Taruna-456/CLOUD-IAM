
from auditor.demo_data import sample_inventory
from auditor.analyzer import analyze_inventory

def test_demo_scan_has_findings():
    result = analyze_inventory(sample_inventory())
    assert result["user_count"] >= 1
    assert result["finding_count"] > 0
    assert result["risk_score"] < 100
    assert any(f["rule_id"] == "IAM004" for f in result["findings"])
