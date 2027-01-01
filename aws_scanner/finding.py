from dataclasses import dataclass

SEVERITIES = ["critical", "high", "medium", "low"]


@dataclass
class Finding:
    check_id: str
    severity: str
    resource: str
    description: str
    fix: str

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unknown severity: {self.severity}")
