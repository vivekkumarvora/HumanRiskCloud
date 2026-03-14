from auth import get_current_user
from auth import verify_password, create_access_token
from database import User
from apscheduler.schedulers.background import BackgroundScheduler
ORGANISATION_ID = "demo_company"
from sqlalchemy.orm import Session
from sqlalchemy import desc
from database import SessionLocal, Base, engine, RiskRecord
from fastapi import FastAPI
from ingestion import get_signin_events
from normalizer import normalize_signin_events
from scoring_engine import calculate_risk
from fastapi import Depends
from auth import get_current_user

Base.metadata.create_all(bind=engine)

app = FastAPI()

# ---------------------------------------
# BACKGROUND RISK ANALYSIS FUNCTION
# ---------------------------------------

def run_risk_analysis():

    raw_events = get_signin_events()

    signals = normalize_signin_events(raw_events)

    risk_results = calculate_risk(signals)

    db = SessionLocal()

    for r in risk_results:

        existing = db.query(RiskRecord).filter(RiskRecord.user == r["user"]).first()

        if existing:
            existing.risk_score = r["risk_score"]
            existing.risk_level = r["risk_level"]
            existing.pathways = ",".join(r["risk_pathways"])

        else:
            record = RiskRecord(
                organisation_id=ORGANISATION_ID,
                user=r["user"],
                risk_score=r["risk_score"],
                risk_level=r["risk_level"],
                pathways=",".join(r["risk_pathways"])
            )
            db.add(record)

    db.commit()

@app.get("/")
def root():
    return {"message": "HumanRiskCloud MVP backend running"}

@app.get("/risk/{user}")
def get_risk(user: str, current_user: dict = Depends(get_current_user)):

    # temporary demo score
    risk_score = 65

    return {
        "user": user,
        "risk_score": risk_score,
        "remediation": "Security awareness training"
    }

@app.get("/signals")
def get_signals(current_user: dict = Depends(get_current_user)):

    db = SessionLocal()

    organisation_id = current_user["organisation_id"]

    raw_events = get_signin_events()

    signals = normalize_signin_events(raw_events)

    risk_results = calculate_risk(signals)

    for r in risk_results:

        # Check if user already exists for this organisation
        existing = db.query(RiskRecord).filter(
            RiskRecord.user == r["user"],
            RiskRecord.organisation_id == organisation_id
        ).first()

        if existing:
            # Update existing record
            existing.risk_score = r["risk_score"]
            existing.risk_level = r["risk_level"]
            existing.pathways = ",".join(r["risk_pathways"])

        else:
            # Create new record if user does not exist
            record = RiskRecord(
                user=r["user"],
                organisation_id=organisation_id,
                risk_score=r["risk_score"],
                risk_level=r["risk_level"],
                pathways=",".join(r["risk_pathways"])
            )
            
            db.add(record)

    db.commit()

    return risk_results

@app.get("/risk-history")
def get_risk_history(current_user: dict = Depends(get_current_user)):

    db = SessionLocal()

    organisation_id = current_user["organisation_id"]

    records = db.query(RiskRecord).filter(
        RiskRecord.organisation_id == organisation_id
    ).all()

    history = []

    for r in records:

        history.append({
            "user": r.user,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "pathways": r.pathways,
            "timestamp": r.timestamp
        })

    return history

@app.get("/organisation-risk")
def get_organisation_risk(current_user: dict = Depends(get_current_user)):

    db = SessionLocal()

    organisation_id = current_user["organisation_id"]

    records = db.query(RiskRecord).filter(
        RiskRecord.organisation_id == organisation_id
    ).all()

    if not records:
        return {"message": "No risk data available"}

    total_score = 0
    user_count = 0

    high = 0
    medium = 0
    low = 0

    for r in records:

        total_score += r.risk_score
        user_count += 1

        if r.risk_level == "HIGH":
            high += 1
        elif r.risk_level == "MEDIUM":
            medium += 1
        else:
            low += 1

    organisation_score = int(total_score / user_count)

    return {

        "organisation_risk_score": organisation_score,

        "risk_distribution": {
            "high_risk_users": high,
            "medium_risk_users": medium,
            "low_risk_users": low
        },

        "total_users_analysed": user_count
    }

# ---------------------------------------
# SCHEDULER
# ---------------------------------------

scheduler = BackgroundScheduler()

scheduler.add_job(run_risk_analysis, 'interval', minutes=5)

run_risk_analysis()
scheduler.start()

# ---------------------------------------
# TOP RISK USERS (DASHBOARD)
# ---------------------------------------

@app.get("/top-risk-users")
def get_top_risk_users(current_user: dict = Depends(get_current_user)):

    db = SessionLocal()

    # Extract organisation from token
    organisation_id = current_user["organisation_id"]

    records = db.query(RiskRecord).filter(
        RiskRecord.organisation_id == organisation_id
    ).order_by(desc(RiskRecord.risk_score)).limit(10).all()

    users = []

    for r in records:

        users.append({
            "user": r.user,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "last_updated": r.timestamp
        })

    return {
        "top_risk_users": users
    }

# ---------------------------------------
# USER RISK DETAILS (INVESTIGATION)
# ---------------------------------------

@app.get("/user-risk/{user}")
def get_user_risk(user: str, current_user: dict = Depends(get_current_user)):

    db = SessionLocal()

    organisation_id = current_user["organisation_id"]

    record = db.query(RiskRecord).filter(
        RiskRecord.organisation_id == organisation_id,
        RiskRecord.user == user
    ).first()

    if not record:
        return {"message": "User not found"}

    return {
        "user": record.user,
        "risk_score": record.risk_score,
        "risk_level": record.risk_level,
        "risk_pathways": record.pathways,
        "last_updated": record.timestamp
    }

# ---------------------------------------
# SECURITY RECOMMENDATIONS (DASHBOARD)
# ---------------------------------------

@app.get("/recommended-actions")
def get_recommended_actions(current_user: dict = Depends(get_current_user)):

    db = SessionLocal()

    organisation_id = current_user["organisation_id"]

    records = db.query(RiskRecord).filter(
        RiskRecord.organisation_id == organisation_id
    ).all()

    training = 0
    account_review = 0
    credential_reset = 0

    for r in records:

        if r.risk_level == "HIGH":

            training += 1
            account_review += 1
            credential_reset += 1

        elif r.risk_level == "MEDIUM":

            training += 1

    return {

        "recommended_actions": {

            "security_training_required": training,
            "accounts_requiring_review": account_review,
            "credential_resets_recommended": credential_reset

        }

    }

@app.post("/login")
def login(email: str, password: str):

    db = SessionLocal()

    user = db.query(User).filter(User.email == email).first()

    if not user:
        return {"error": "Invalid credentials"}

    if not verify_password(password, user.password_hash):
        return {"error": "Invalid credentials"}

    token = create_access_token({
        "email": user.email,
        "organisation_id": user.organisation_id,
        "role": user.role
    })

    return {
        "access_token": token,
        "token_type": "bearer"
    }