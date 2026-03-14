from streamlit_cookies_manager import EncryptedCookieManager
import streamlit as st
import requests
import pandas as pd
import plotly.graph_objects as go
from datetime import datetime, timedelta
import json

API_URL = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="HumanRiskCloud Dashboard",
    layout="wide"
)

# --------------------------------------------------
# COOKIE MANAGER (PERSIST LOGIN AFTER REFRESH)
# --------------------------------------------------

cookies = EncryptedCookieManager(
    prefix="humanriskcloud",
    password="super_secure_password_change_this"
)

if not cookies.ready():
    st.stop()

# --------------------------------------------------
# UI STYLE
# --------------------------------------------------

st.markdown("""
<style>
[data-testid="stMetricValue"] {
    font-size: 42px;
    font-weight: 700;
}
[data-testid="stMetricLabel"] {
    font-size: 16px;
}
</style>
""", unsafe_allow_html=True)

# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------

if "token" not in st.session_state:
    st.session_state.token = None

if "token_expiry" not in st.session_state:
    st.session_state.token_expiry = None


# --------------------------------------------------
# RESTORE TOKEN FROM COOKIE
# --------------------------------------------------

if cookies.get("auth_token") and st.session_state.token is None:

    saved = json.loads(cookies.get("auth_token"))

    expiry = datetime.fromisoformat(saved["expiry"])

    if datetime.now() < expiry:

        st.session_state.token = saved["token"]
        st.session_state.token_expiry = expiry


# --------------------------------------------------
# LOGIN FUNCTION
# --------------------------------------------------

def login(email, password):

    response = requests.post(
        f"{API_URL}/login",
        params={
            "email": email,
            "password": password
        }
    )

    if response.status_code == 200:

        token = response.json()["access_token"]

        expiry = datetime.now() + timedelta(hours=1)

        st.session_state.token = token
        st.session_state.token_expiry = expiry

        # save in cookie
        cookies["auth_token"] = json.dumps({
            "token": token,
            "expiry": expiry.isoformat()
        })

        cookies.save()

        st.success("Login successful")

        st.rerun()

    else:

        st.error("Login failed. Please try again.")


# --------------------------------------------------
# LOGIN SCREEN
# --------------------------------------------------

if (
    st.session_state.token is None
    or datetime.now() > st.session_state.token_expiry
):

    st.markdown(
        "<h1 style='text-align:center;'>HumanRiskCloud</h1>",
        unsafe_allow_html=True
    )

    st.markdown(
        "<h3 style='text-align:center;'>Security Risk Dashboard</h3>",
        unsafe_allow_html=True
    )

    col1, col2, col3 = st.columns([1,2,1])

    with col2:

        email = st.text_input("Email")
        password = st.text_input("Password", type="password")

        if st.button("Login", width="stretch"):
            login(email, password)

    st.stop()


# --------------------------------------------------
# AUTH HEADER
# --------------------------------------------------

headers = {
    "Authorization": f"Bearer {st.session_state.token}"
}


# -------------------------
# DASHBOARD TABS
# -------------------------

if st.session_state.token:

    st.sidebar.title("HumanRiskCloud")

    st.sidebar.markdown("---")

    if "page" not in st.session_state:
        st.session_state.page = "Overview"

    if st.sidebar.button("Overview", width="stretch"):
        st.session_state.page = "Overview"

    if st.sidebar.button("Risky Users", width="stretch"):
        st.session_state.page = "Risky Users"

    if st.sidebar.button("User Investigation", width="stretch"):
        st.session_state.page = "User Investigation"

    if st.sidebar.button("Remediation", width="stretch"):
        st.session_state.page = "Remediation"


    page = st.session_state.page

    # =================================
    # TAB 1 — OVERVIEW
    # =================================

    if page == "Overview":

        st.header("Organisation Risk Overview")

        response = requests.get(
            f"{API_URL}/organisation-risk",
            headers=headers
        )

        if response.status_code == 200:

            data = response.json()

            risk_score = data.get("organisation_risk_score", 0)

            col1, col2 = st.columns([1,1])

            # -----------------------------
            # Risk Gauge (Backend Driven)
            # -----------------------------

            with col1:

                fig = go.Figure(go.Indicator(
                    mode="gauge+number",
                    value=risk_score,
                    title={'text': "Organisation Risk Score"},
                    gauge={
                        'axis': {'range': [0,100]},
                        'bar': {'color': "red"},
                        'steps': [
                            {'range':[0,40],'color':'green'},
                            {'range':[40,70],'color':'orange'},
                            {'range':[70,100],'color':'red'}
                        ]
                    }
                ))

                st.plotly_chart(fig, width="stretch")

        else:

            st.error("Unable to retrieve organisation risk data from backend")


    # =================================
    # TAB 2 — RISKY USERS
    # =================================

    if page == "Risky Users":

        st.header("Top Risk Users")

        response = requests.get(
            f"{API_URL}/top-risk-users",
            headers=headers
        )

        if response.status_code == 200:

            data = response.json()

            users = data.get("top_risk_users", [])

            if users:

                df = pd.DataFrame(users)

                # Display exactly what backend returns
                st.dataframe(
                    df,
                    width="stretch"
                )

            else:

                st.info("No risky users detected.")

        else:

            st.error("Unable to retrieve risky user data from backend")


    # =================================
    # TAB 3 — USER INVESTIGATION
    # =================================

    if page == "User Investigation":

        st.header("User Risk Investigation")

        user_email = st.text_input("Enter User Email")

        if st.button("Investigate User"):

            response = requests.get(
                f"{API_URL}/user-risk/{user_email}",
                headers=headers
            )

            if response.status_code == 200:

                data = response.json()

                st.subheader("User Risk Profile")

                col1, col2 = st.columns(2)

                with col1:
                    st.write("User:", data["user"])
                    st.write("Risk Score:", data["risk_score"])
                    st.write("Risk Level:", data["risk_level"])

                with col2:
                    st.write("Risk Pathways:", data["risk_pathways"])
                    st.write("Last Updated:", data["last_updated"])

                st.divider()

                # ---------------------------------
                # Behaviour Timeline (Backend Only)
                # ---------------------------------

                st.subheader("Behaviour Timeline")

                history_response = requests.get(
                    f"{API_URL}/risk-history",
                    headers=headers
                )

                signals_response = requests.get(
                    f"{API_URL}/signals",
                    headers=headers
                )

                if history_response.status_code == 200 and signals_response.status_code == 200:

                    history = history_response.json()
                    signals = signals_response.json()

                    user_history = [h for h in history if h["user"] == user_email]
                    user_signals = [s for s in signals if s["user"] == user_email]

                    timeline_events = []

                    for record in user_history:

                        timestamp = record["timestamp"]

                        for signal_record in user_signals:

                            explanations = signal_record.get("decision_explanation", [])

                            for explanation in explanations:

                                timeline_events.append({
                                    "Time": timestamp,
                                    "Behaviour Event": explanation
                                })

                    if timeline_events:

                        timeline_df = pd.DataFrame(timeline_events)

                        timeline_df = timeline_df.drop_duplicates()

                        timeline_df = timeline_df.sort_values("Time")

                        st.dataframe(
                            timeline_df,
                            width="stretch"
                        )

                    else:

                        st.info("No behaviour timeline available for this user.")

                else:

                    st.error("Unable to retrieve behaviour data from backend")

            else:

                st.error("User not found")

    # =================================
    # TAB 4 — REMEDIATION
    # =================================

    if page == "Remediation":

        st.header("Remediation")

        response = requests.get(
            f"{API_URL}/signals",
            headers=headers
        )

        if response.status_code == 200:

            data = response.json()

            rows = []

            for user in data:

                email = user["user"]
                risk_score = user.get("risk_score")
                risk_level = user["risk_level"]
                actions = user.get("recommended_actions", [])

                remediation_text = ", ".join(actions)

                rows.append({
                    "User": email,
                    "Risk Score": risk_score,
                    "Risk Level": risk_level,
                    "Remediation": remediation_text
                })

            df = pd.DataFrame(rows)

            st.dataframe(df, width="stretch")

        else:

            st.error("Unable to retrieve remediation data from backend")