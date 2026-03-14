def get_signin_events():

    events = {
        "value": [

            {
                "userPrincipalName": "james@humanriskcloud.com",
                "ipAddress": "185.23.45.12",
                "location": {"countryOrRegion": "Russia"},
                "status": {"errorCode": 0},
                "fileAccess": False,
                "phishingClick": True,
                "phishingCredentialSubmit": False
            },

            {
                "userPrincipalName": "james@humanriskcloud.com",
                "ipAddress": "185.23.45.12",
                "location": {"countryOrRegion": "Russia"},
                "status": {"errorCode": 50053},
                "fileAccess": True,
                "phishingClick": True,
                "phishingCredentialSubmit": False
            },

            {
                "userPrincipalName": "alice@humanriskcloud.com",
                "ipAddress": "20.10.30.5",
                "location": {"countryOrRegion": "UK"},
                "status": {"errorCode": 0},
                "fileAccess": True,
                 "phishingClick": True,
                "phishingCredentialSubmit": True
            }

        ]
    }

    return events