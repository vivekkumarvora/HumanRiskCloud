import requests

TENANT_ID = "f467fa82-4ac0-45e0-bfa8-49692a77b4b2"
CLIENT_ID = "c4619fd4-b314-455d-8048-7d347df54ec3"
CLIENT_SECRET = "qL48Q~RR48lVB6hI_ShgJgeLclZdsnASghYsraBS"

AUTH_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"

def get_access_token():

    payload = {
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials"
    }

    response = requests.post(AUTH_URL, data=payload)

    return response.json()["access_token"]