from collections.abc import Iterable
from dataclasses import dataclass

from threat_detection_engine.models import (
    DetectionAlert,
    SecurityIncident,
)


@dataclass(frozen=True, slots=True)
class AttackTechnique:
    """MITRE ATT&CK technique associated with a detection rule."""

    technique_id: str
    name: str
    url: str
    rationale: str


RULE_ATTACK_MAPPING = {
    "AUTH-BRUTE-FORCE": (
        AttackTechnique(
            technique_id="T1110.001",
            name="Password Guessing",
            url="https://attack.mitre.org/techniques/T1110/001/",
            rationale=(
                "Repeated authentication failures are consistent "
                "with potential password guessing."
            ),
        ),
    ),
    "AUTH-PASSWORD-SPRAYING": (
        AttackTechnique(
            technique_id="T1110.003",
            name="Password Spraying",
            url="https://attack.mitre.org/techniques/T1110/003/",
            rationale=(
                "Authentication failures across multiple accounts "
                "are consistent with potential password spraying."
            ),
        ),
    ),
    "AUTH-POTENTIAL-COMPROMISE": (
        AttackTechnique(
            technique_id="T1078",
            name="Valid Accounts",
            url="https://attack.mitre.org/techniques/T1078/",
            rationale=(
                "A successful login following suspicious activity "
                "may indicate misuse of valid credentials."
            ),
        ),
    ),
}


def get_techniques_for_rule(
    rule_id: str,
) -> tuple[AttackTechnique, ...]:
    """Return ATT&CK techniques associated with a rule."""

    return RULE_ATTACK_MAPPING.get(rule_id, ())


def get_techniques_for_alert(
    alert: DetectionAlert,
) -> tuple[AttackTechnique, ...]:
    """Return ATT&CK techniques for a security alert."""

    return get_techniques_for_rule(alert.rule_id)


def get_techniques_for_incident(
    incident: SecurityIncident,
    alerts: Iterable[DetectionAlert],
) -> tuple[AttackTechnique, ...]:
    """Collect unique ATT&CK techniques from related alerts."""

    alerts_by_id = {
        alert.alert_id: alert
        for alert in alerts
    }

    techniques: dict[str, AttackTechnique] = {}

    for alert_id in incident.alert_ids:
        if alert_id not in alerts_by_id:
            raise ValueError(
                f"Missing related alert: {alert_id}"
            )

        for technique in get_techniques_for_alert(
            alerts_by_id[alert_id]
        ):
            techniques[technique.technique_id] = technique

    return tuple(
        techniques[technique_id]
        for technique_id in sorted(techniques)
    )