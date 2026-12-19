"""AuthShield 2.0 security-event collection and threat-detection package."""
from app.detection.detector import (
    analyze_event,
    run_periodic_sweep,
    init_detection_scheduler,
    stop_detection_scheduler,
    TARGETED_TRIGGER_EVENTS,
)
from app.detection.rules import (
    DetectionFinding,
    register_targeted_rule,
    register_sweep_rule,
    get_registered_rules,
)
from app.detection.risk_engine import (
    calculate_risk,
    classify_severity,
    get_risk_policy,
    assess_activity_risk,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)
from app.detection.alert_manager import (
    process_findings,
    build_incident_key,
    get_alerts,
    query_alerts,
    get_alert_by_id,
    update_alert_status,
    count_active_alerts,
    clear_alerts,
)
from app.detection.fail2ban_bridge import (
    exec_fail2ban_client,
    get_fail2ban_status,
    record_fail2ban_action,
)

__all__ = [
    "analyze_event",
    "run_periodic_sweep",
    "init_detection_scheduler",
    "stop_detection_scheduler",
    "TARGETED_TRIGGER_EVENTS",
    "DetectionFinding",
    "register_targeted_rule",
    "register_sweep_rule",
    "get_registered_rules",
    "calculate_risk",
    "classify_severity",
    "get_risk_policy",
    "assess_activity_risk",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "SEVERITY_HIGH",
    "SEVERITY_CRITICAL",
    "process_findings",
    "build_incident_key",
    "get_alerts",
    "query_alerts",
    "get_alert_by_id",
    "update_alert_status",
    "count_active_alerts",
    "clear_alerts",
    "exec_fail2ban_client",
    "get_fail2ban_status",
    "record_fail2ban_action",
]
