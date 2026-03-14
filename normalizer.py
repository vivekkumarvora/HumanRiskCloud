def normalize_signin_events(events):

    signals = []

    for event in events["value"]:

        user = event["userPrincipalName"]

        # failed login
        if event["status"]["errorCode"] != 0:
            signals.append({
                "user": user,
                "signal": "FAILED_LOGIN"
            })

        # unusual location
        if event["location"]["countryOrRegion"] not in ["UK"]:
            signals.append({
                "user": user,
                "signal": "UNUSUAL_LOCATION"
            })

        # suspicious file access
        if event.get("fileAccess") == True and event["status"]["errorCode"] != 0:
            signals.append({
                "user": user,
                "signal": "SUSPICIOUS_ATTACHMENT"
            })

        # phishing click
        if event.get("phishingClick") == True:
            signals.append({
                "user": user,
                "signal": "PHISHING_INTERACTION"
            })

        # credential submission (highest risk)
        if event.get("phishingCredentialSubmit") == True:
            signals.append({
                 "user": user,
                 "signal": "PHISHING_INTERACTION"
            })

    return signals