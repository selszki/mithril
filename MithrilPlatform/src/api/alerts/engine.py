"""
Alert Correlation Engine
Aggregates, deduplicates, chains, and predicts on alerts from all products.
"""
from __future__ import annotations
import uuid
import asyncio
from datetime import datetime, timedelta
from typing import Optional

from shared.models import (
    Alert, AlertSummary, AlertSource, AlertSeverity, AlertStatus,
    CorrelatedIncident, Prediction
)
from ml.predictor import PredictionEngine

# How close (in seconds) two alerts must be to be "simultaneous" (sibling dedup)
TEMPORAL_WINDOW_SECONDS = 300


class AlertCorrelationEngine:
    """
    v1: Temporal clustering + causal chaining + rule-based predictions.
    Future: ML anomaly detection on chains (Phase 3).
    """

    def __init__(self):
        self._alerts: dict[str, Alert] = {}
        self._correlated_incidents: dict[str, CorrelatedIncident] = {}
        self._predictions: dict[str, Prediction] = {}
        self._ingest_counter: int = 0  # Monotonic insertion counter for tiebreaking same-tick timestamps
        self._predictor = PredictionEngine()
        self._sse_publisher = None  # set post-init via attach_publisher()

    # -------------------------------------------------------------------------
    # Ingestion
    # -------------------------------------------------------------------------
    def ingest_alert(self, alert: Alert) -> Alert:
        """Ingest a new alert from any product."""
        if not alert.id:
            alert.id = str(uuid.uuid4())
        alert.created_at = datetime.utcnow()
        self._alerts[alert.id] = alert
        self._ingest_counter += 1

        # Feed alert to prediction engine (history + baseline)
        self._predictor.ingest_alert(alert)

        # Step 1: Temporal sibling clustering (cross-product deduplication)
        self._check_temporal_cluster(alert)

        # Step 2: Causal chain detection — does this alert complete a known chain?
        chain_ids, matched_rule_index = self._find_causal_chain(alert)
        if chain_ids:
            incident = self._create_correlated_incident(alert, chain_ids, matched_rule_index)
            self._emit_incident(incident)
            # Step 3: Chain prediction
            chain_pred = self._predictor.predict_from_chain(incident, self._alerts)
            if chain_pred:
                self._predictions[chain_pred.id] = chain_pred
                self._emit_prediction(chain_pred)

        # Step 4: Single-alert prediction
        pred = self._predict(alert)
        if pred:
            self._predictions[pred.id] = pred

        # Emit to SSE stream
        self._emit_alert(alert)

        return alert

    # -------------------------------------------------------------------------
    # Temporal Clustering (sibling deduplication)
    # -------------------------------------------------------------------------
    def _check_temporal_cluster(self, incoming: Alert) -> None:
        """
        If a near-simultaneous alert from a different product on the same org
        exists, link them as correlated siblings.
        """
        window = timedelta(seconds=TEMPORAL_WINDOW_SECONDS)
        cutoff = incoming.created_at - window

        candidates = [
            a for a in self._alerts.values()
            if a.org_id == incoming.org_id
            and a.source != incoming.source
            and a.created_at <= incoming.created_at
            and not a.correlated
            and a.id != incoming.id
        ]

        for candidate in candidates:
            candidate.correlated = True
            if incoming.id not in candidate.correlation_chain:
                candidate.correlation_chain.append(incoming.id)
            if candidate.id not in incoming.correlation_chain:
                incoming.correlation_chain.append(candidate.id)

    # -------------------------------------------------------------------------
    # Causal Chaining
    # -------------------------------------------------------------------------
    # Each rule: (trigger_sequence, title, description)
    # The sequence must occur IN ORDER for a chain to be valid.
    CAUSAL_RULES: list[tuple[list[str], str, str]] = [
        (
            ["breach_found", "credential_found"],
            "Breach → Credential reuse",
            "Breach detected followed by credential exposure — credential stuffing likely"
        ),
        (
            ["dns_suspicious", "subdomain_takeover_detected"],
            "DNS → Subdomain takeover",
            "Suspicious DNS activity followed by subdomain takeover detection"
        ),
        (
            ["broker_found", "dns_suspicious"],
            "Broker exposure → Targeting",
            "Data broker exposure followed by DNS reconnaissance — possible targeting campaign"
        ),
        (
            ["spear_phishing_detected", "suspicious_login"],
            "Phishing → Unauthorized access",
            "Spear-phishing detected followed by suspicious login — account compromise likely"
        ),
        (
            ["breach_found", "dns_suspicious"],
            "Breach → DNS reconnaissance",
            "Breach followed by DNS activity — attacker mapping attack surface"
        ),
    ]

    # Flat list of trigger type lists — used by is_chain_starter()
    CAUSAL_RULES_TYPES: list[list[str]] = [
        ["breach_found", "credential_found"],
        ["dns_suspicious", "subdomain_takeover_detected"],
        ["broker_found", "dns_suspicious"],
        ["spear_phishing_detected", "suspicious_login"],
        ["breach_found", "dns_suspicious"],
    ]

    def _find_causal_chain(self, incoming: Alert) -> tuple[list[str], int | None]:
        """
        Check if incoming alert completes a causal chain.
        Returns (chain_ids, matched_rule_index) if found, else ([], None).

        An alert type is a true "chain starter" only if it NEVER appears at
        index > 0 in any causal rule. If it appears at idx > 0 somewhere, we
        need to look for prior alerts in that chain position.
        """
        def is_true_chain_starter(alert_type: str) -> bool:
            for types in self.CAUSAL_RULES_TYPES:
                if alert_type in types and types.index(alert_type) > 0:
                    return False
            return True

        for rule_idx, (trigger_types, _, _) in enumerate(self.CAUSAL_RULES):
            if incoming.alert_type not in trigger_types:
                continue

            idx = trigger_types.index(incoming.alert_type)

            # True chain starter at idx 0: nothing prior needed, wait for the next link
            if idx == 0 and is_true_chain_starter(incoming.alert_type):
                return [], None

            # Chain completer at idx 0 in this rule: skip (not the right rule —
            # we want the rule where this type is the completing link, not starting link)
            if idx == 0:
                continue

            # At idx > 0: build chain from prior alert types in this rule
            prior_types = trigger_types[:idx]
            org_prior = [
                a for a in self._alerts.values()
                if a.org_id == incoming.org_id
                and a.id != incoming.id
                and a.created_at <= incoming.created_at
            ]

            chain_ids: list[str] = []
            for prior_type in prior_types:
                matched = next(
                    (a.id for a in org_prior if a.alert_type == prior_type and a.id not in chain_ids),
                    None
                )
                if matched:
                    chain_ids.append(matched)

            if chain_ids and len(chain_ids) == len(prior_types):
                return chain_ids, rule_idx

        return [], None

    # -------------------------------------------------------------------------
    # Correlated Incident Creation
    # -------------------------------------------------------------------------
    def _create_correlated_incident(self, primary: Alert, chain_ids: list[str], matched_rule_index: int | None = None) -> CorrelatedIncident:
        all_ids = chain_ids + [primary.id]
        all_alerts = [self._alerts[i] for i in all_ids if i in self._alerts]

        # Use the matched rule index if provided, otherwise find the rule where
        # primary.alert_type is the completing link (idx > 0)
        if matched_rule_index is not None:
            _, title, _ = self.CAUSAL_RULES[matched_rule_index]
        else:
            title = f"Correlated incident: {primary.alert_type}"
            for i, types in enumerate(self.CAUSAL_RULES_TYPES):
                if primary.alert_type in types:
                    idx_in_rule = types.index(primary.alert_type)
                    if idx_in_rule > 0:
                        _, title, _ = self.CAUSAL_RULES[i]
                        break

        # Highest severity in the chain
        severity_rank = {"P1_CRITICAL": 0, "P2_HIGH": 1, "P3_MEDIUM": 2, "P4_LOW": 3, "P5_INFO": 4}
        severity = min(all_alerts, key=lambda a: severity_rank.get(a.severity, 99)).severity

        incident = CorrelatedIncident(
            id=str(uuid.uuid4()),
            title=title,
            description=f"Cross-product incident involving {len(all_alerts)} alerts",
            severity=severity,
            status=AlertStatus.ACTIVE,
            org_id=primary.org_id,
            created_at=primary.created_at,
            alerts=all_ids,
            alert_sources=sorted(list({a.source for a in all_alerts})),
        )
        self._correlated_incidents[incident.id] = incident

        for alert in all_alerts:
            alert.correlated = True
            if incident.id not in alert.correlation_chain:
                alert.correlation_chain.append(incident.id)

        return incident

    # -------------------------------------------------------------------------
    # Predictions (v1 — rule-based; Phase 3: ML replaces this)
    # -------------------------------------------------------------------------
    PREDICTION_RULES: list[tuple[set[str], str, str, list[str]]] = [
        (
            {"breach_found"},
            "likely_credential_reuse",
            "Breach typically precedes credential reuse attacks within 48h",
            ["Force password reset across org", "Audit recent login activity", "Check for credential stuffing attempts"]
        ),
        (
            {"spear_phishing_detected"},
            "likely_account_compromise",
            "Spear-phishing often precedes account compromise",
            ["Audit email logs for similar attempts", "Alert affected users", "Review email filtering rules"]
        ),
        (
            {"dns_suspicious"},
            "likely_reconnaissance",
            "DNS reconnaissance often precedes attack campaigns",
            ["Check for newly registered subdomains", "Review DNS records for your domain"]
        ),
    ]

    def _predict(self, alert: Alert) -> Optional[Prediction]:
        for types, pred, explanation, suggestions in self.PREDICTION_RULES:
            if alert.alert_type in types:
                return Prediction(
                    id=str(uuid.uuid4()),
                    model="rule_v1",
                    prediction=pred,
                    confidence=0.75,
                    explanation=explanation,
                    suggested_actions=suggestions,
                    created_at=datetime.utcnow(),
                )
        return None

    # -------------------------------------------------------------------------
    # Alert operations
    # -------------------------------------------------------------------------
    def attach_publisher(self, publisher) -> None:
        """Attach the SSE publisher for real-time event streaming."""
        self._sse_publisher = publisher

    def _emit_alert(self, alert: Alert) -> None:
        """Emit alert to SSE stream if publisher is attached."""
        if self._sse_publisher is not None:
            self._sse_publisher.publish_alert(alert.model_dump(mode="json"))

    def _emit_incident(self, incident: CorrelatedIncident) -> None:
        """Emit correlated incident to SSE stream if publisher is attached."""
        if self._sse_publisher is not None:
            self._sse_publisher.publish_incident(incident.model_dump(mode="json"))

    def _emit_prediction(self, prediction: Prediction) -> None:
        """Emit prediction to SSE stream if publisher is attached."""
        if self._sse_publisher is not None:
            self._sse_publisher.publish_prediction(prediction.model_dump(mode="json"))

    def get_alert(self, alert_id: str) -> Optional[Alert]:
        return self._alerts.get(alert_id)

    def acknowledge_alert(self, alert_id: str) -> Optional[Alert]:
        alert = self._alerts.get(alert_id)
        if alert:
            alert.status = AlertStatus.ACKNOWLEDGED
            alert.acknowledged_at = datetime.utcnow()
            alert.updated_at = datetime.utcnow()
        return alert

    def escalate_alert(self, alert_id: str, note: str = "") -> Optional[Alert]:
        alert = self._alerts.get(alert_id)
        if alert:
            severity_rank = list(AlertSeverity)
            current_idx = severity_rank.index(alert.severity)
            if current_idx > 0:
                alert.severity = severity_rank[current_idx - 1]
            alert.status = AlertStatus.ESCALATED
            alert.updated_at = datetime.utcnow()
            if note:
                alert.payload["escalation_note"] = note
        return alert

    def list_alerts(
        self,
        source: AlertSource | None = None,
        severity: AlertSeverity | None = None,
        status: AlertStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AlertSummary]:
        results = list(self._alerts.values())
        if source:
            results = [a for a in results if a.source == source]
        if severity:
            results = [a for a in results if a.severity == severity]
        if status:
            results = [a for a in results if a.status == status]

        results.sort(key=lambda a: a.created_at, reverse=True)
        results = results[offset:offset + limit]

        return [
            AlertSummary(
                id=a.id,
                source=a.source,
                source_product=a.source_product,
                alert_type=a.alert_type,
                severity=a.severity,
                status=a.status,
                title=a.title,
                created_at=a.created_at,
                correlated=a.correlated,
            )
            for a in results
        ]

    def list_correlated_incidents(self, limit: int = 50) -> list[CorrelatedIncident]:
        results = sorted(self._correlated_incidents.values(), key=lambda i: i.created_at, reverse=True)
        return results[:limit]

    def list_predictions(self) -> list[dict]:
        return [
            {
                "id": p.id,
                "model": p.model,
                "prediction": p.prediction,
                "confidence": p.confidence,
                "explanation": p.explanation,
                "suggested_actions": p.suggested_actions,
                "created_at": p.created_at.isoformat(),
            }
            for p in self._predictions.values()
        ]
