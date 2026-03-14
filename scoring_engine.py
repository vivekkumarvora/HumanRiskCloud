from baseline_engine import update_baseline, check_location_anomaly
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# ---------------------------------------
# HUMAN READABLE EXPLANATIONS
# ---------------------------------------

SIGNAL_EXPLANATIONS = {
    "FAILED_LOGIN": "Multiple failed login attempts detected",
    "UNUSUAL_LOCATION": "User logged in from an unusual geographic location",
    "PHISHING_INTERACTION": "User interacted with a simulated phishing email",
    "SUSPICIOUS_ATTACHMENT": "User accessed a suspicious email attachment"
}

# ---------------------------------------
# SIGNAL BASE WEIGHTS
# ---------------------------------------

SIGNAL_WEIGHTS = {
    "FAILED_LOGIN": 25,
    "UNUSUAL_LOCATION": 30,
    "PHISHING_INTERACTION": 40,
    "SUSPICIOUS_ATTACHMENT": 35
}


# ---------------------------------------
# CORRELATION RULES
# ---------------------------------------

CORRELATION_RULES = [
    ("FAILED_LOGIN", "UNUSUAL_LOCATION", 25),
    ("PHISHING_INTERACTION", "SUSPICIOUS_ATTACHMENT", 30),
]


# ---------------------------------------
# RISK PATHWAYS
# ---------------------------------------

RISK_PATHWAYS = {
    "CREDENTIAL_COMPROMISE": [
        "PHISHING_INTERACTION",
        "FAILED_LOGIN",
        "UNUSUAL_LOCATION"
    ],

    "MALWARE_EXPOSURE": [
        "SUSPICIOUS_ATTACHMENT"
    ]
}


# ---------------------------------------
# TIME WINDOW FOR EVENT CORRELATION
# ---------------------------------------

CORRELATION_WINDOW = timedelta(hours=2)


# ---------------------------------------
# MAIN RISK ENGINE
# ---------------------------------------

def calculate_risk(signals):

    user_events = defaultdict(list)

    # group signals by user
    for s in signals:

        user = s["user"]

        user_events[user].append({
            "signal": s["signal"],
            "timestamp": datetime.now(timezone.utc)
        })


    results = []

    for user, events in user_events.items():

        score = 0
        pathways_detected = []
        explanation = []

        signals_present = list(set([e["signal"] for e in events]))

        # ---------------------------------------
        # BEHAVIOUR BASELINE DETECTION
        # ---------------------------------------
    
        for e in events:

            location = e.get("location")

            if location:

                if check_location_anomaly(user, location):

                    score += 20

                    explanation.append(
                        f"Behaviour anomaly detected: login from unusual location {location}"
                    )

                update_baseline(user, location)

        # ---------------------------------------
        # BASE SIGNAL SCORING
        # ---------------------------------------

        for e in signals_present:

            weight = SIGNAL_WEIGHTS.get(e, 0)
            score += weight

            explanation.append(
                SIGNAL_EXPLANATIONS.get(e, f"Security event detected: {e}")
            )


        # ---------------------------------------
        # CORRELATION RULES
        # ---------------------------------------

        for rule in CORRELATION_RULES:

            if rule[0] in signals_present and rule[1] in signals_present:

                score += rule[2]

                explanation.append(
                    "Multiple related security events occurred within a short time period"
                )


        # ---------------------------------------
        # TIME WINDOW CORRELATION
        # ---------------------------------------

        events_sorted = sorted(events, key=lambda x: x["timestamp"])

        time_correlation_detected = False

        for i in range(len(events_sorted)-1):

            current_event = events_sorted[i]
            next_event = events_sorted[i+1]

            if next_event["timestamp"] - current_event["timestamp"] <= CORRELATION_WINDOW:

                score += 10
                time_correlation_detected = True

        if time_correlation_detected:
                
            msg = "Multiple related security events occurred within a short time period"
            if msg not in explanation:
                explanation.append(msg)


        # ---------------------------------------
        # RISK PATHWAY DETECTION
        # ---------------------------------------

        for pathway, required_signals in RISK_PATHWAYS.items():

            if all(sig in signals_present for sig in required_signals):

                pathways_detected.append(pathway)

                score += 40

                explanation.append(
                    "Combined behaviour suggests a potential security risk pattern"
                )

        # ---------------------------------------
        # NORMALIZE SCORE (0–100 SCALE)
        # ---------------------------------------

        MAX_SCORE = 150

        normalized_score = int((score / MAX_SCORE) * 100)

        if normalized_score > 100:
            normalized_score = 100

        # ---------------------------------------
        # RISK CLASSIFICATION
        # ---------------------------------------

        if normalized_score >= 80:

            risk_level = "HIGH"

            remediation = [
                "Immediate security awareness training",
                "Account review by administrator",
                "Credential reset"
            ]

        elif normalized_score >= 40:

            risk_level = "MEDIUM"

            remediation = [
                "Targeted security training",
                "User monitoring"
            ]

        else:

            risk_level = "LOW"

            remediation = [
                "Monitor behaviour"
            ]

        results.append({
            "user": user,
            "signals_detected": signals_present,
            "risk_score": normalized_score,
            "risk_level": risk_level,
            "risk_pathways": pathways_detected,
            "recommended_actions": remediation,
            "decision_explanation": explanation
        })


    return results