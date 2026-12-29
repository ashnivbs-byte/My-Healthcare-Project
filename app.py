import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
from datetime import date, datetime
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st


APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "data"
DATA_FILES = {
    "users": "users.json",
    "patients": "patients.json",
    "doctors": "doctors.json",
    "hospitals": "hospitals.json",
    "appointments": "appointments.json",
    "referrals": "referrals.json",
    "notifications": "notifications.json",
    "activity": "activity.json",
}
REQUIRED_FIELDS = {
    "users": {"id", "name", "mobile", "role", "password_hash"},
    "patients": {
        "id", "user_id", "full_name", "age", "gender", "mobile", "aadhaar",
        "village", "district", "state", "doctor_id",
    },
    "doctors": {"id", "user_id", "name", "specialization"},
    "hospitals": {
        "id", "name", "address", "village", "district", "state", "contact",
        "departments", "services", "facilities",
    },
    "appointments": {"id", "patient_id", "doctor_id", "date", "time", "status"},
    "referrals": {
        "id", "patient_id", "doctor_id", "hospital_id", "specialty", "urgency", "status",
    },
    "notifications": {"id", "user_id", "message", "created_at", "read"},
    "activity": {"id", "actor", "action", "timestamp"},
}
PASSWORD_ITERATIONS = 310_000
DATA_LOCK = threading.RLock()
TIME_SLOTS = [
    "09:00 AM", "09:30 AM", "10:00 AM", "10:30 AM", "11:00 AM",
    "11:30 AM", "12:00 PM", "02:00 PM", "02:30 PM", "03:00 PM",
    "03:30 PM", "04:00 PM",
]
REFERRAL_STATUSES = ["pending", "accepted", "in progress", "completed", "rejected"]
SPECIALTIES = [
    "General Medicine", "Cardiology", "Pediatrics", "Orthopedics",
    "Gynecology", "Dermatology", "Ophthalmology", "Dental",
]
GENDERS = ["Female", "Male", "Other", "Prefer not to say"]

st.set_page_config(
    page_title="RuralCare | Care, closer to home",
    page_icon="💚",
    layout="wide",
    initial_sidebar_state="expanded",
)


class DataStoreError(Exception):
    """Raised when a JSON data file cannot safely be read or written."""


def _file_path(name):
    if name not in DATA_FILES:
        raise DataStoreError("An unrecognized data file was requested.")
    return DATA_DIR / DATA_FILES[name]


def read_records(name):
    path = _file_path(name)
    if not path.exists():
        return []
    try:
        raw = path.read_text(encoding="utf-8")
        if not raw.strip():
            return []
        records = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DataStoreError(
            "{} could not be read. Check that it contains valid JSON.".format(path.name)
        ) from exc
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise DataStoreError("{} must contain a JSON list of records.".format(path.name))
    for index, record in enumerate(records, start=1):
        missing = REQUIRED_FIELDS[name] - record.keys()
        if missing:
            raise DataStoreError(
                "{} record {} is missing required fields.".format(path.name, index)
            )
        list_fields = (
            {"departments", "services", "facilities"} if name == "hospitals" else set()
        )
        if any(not isinstance(record[field], list) for field in list_fields):
            raise DataStoreError("{} record {} has invalid service lists.".format(path.name, index))
        for field in REQUIRED_FIELDS[name] - {"age", "read"} - list_fields:
            if not isinstance(record[field], str):
                raise DataStoreError(
                    "{} record {} contains invalid field values.".format(path.name, index)
                )
        if any(
            not isinstance(value, str)
            for field in list_fields for value in record[field]
        ):
            raise DataStoreError("{} record {} has invalid service lists.".format(path.name, index))
        if name == "users" and record["role"] not in {"patient", "doctor", "hospital", "admin"}:
            raise DataStoreError("{} record {} has an invalid role.".format(path.name, index))
        if name == "patients" and (
            not isinstance(record["age"], int) or isinstance(record["age"], bool)
            or not 1 <= record["age"] <= 120
        ):
            raise DataStoreError("{} record {} has an invalid age.".format(path.name, index))
        if name == "notifications" and not isinstance(record["read"], bool):
            raise DataStoreError("{} record {} has an invalid read state.".format(path.name, index))
        if name == "referrals" and record["status"] not in REFERRAL_STATUSES:
            raise DataStoreError("{} record {} has an invalid referral status.".format(path.name, index))
    return records


def write_records(name, records):
    path = _file_path(name)
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise DataStoreError("Only a list of records can be saved.")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(DATA_DIR), delete=False
        ) as temp_file:
            temp_path = Path(temp_file.name)
            json.dump(records, temp_file, ensure_ascii=False, indent=2)
            temp_file.write("\n")
        os.replace(str(temp_path), str(path))
    except OSError as exc:
        if temp_path and temp_path.exists():
            temp_path.unlink()
        raise DataStoreError("{} could not be saved.".format(path.name)) from exc


def new_id():
    return secrets.token_hex(8)


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PASSWORD_ITERATIONS
    )
    return "{}${}".format(salt, digest.hex())


def verify_password(password, stored_hash):
    try:
        salt, expected = stored_hash.split("$", 1)
        actual = hash_password(password, salt).split("$", 1)[1]
    except (AttributeError, ValueError):
        return False
    return hmac.compare_digest(actual, expected)


def _demo_user(user_id, name, mobile, role, password, extra=None):
    record = {
        "id": user_id,
        "name": name,
        "mobile": mobile,
        "role": role,
        "password_hash": hash_password(password),
        "created_at": datetime.now().isoformat(timespec="seconds"),
    }
    if extra:
        record.update(extra)
    return record


def initialize_data():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for name in DATA_FILES:
        path = _file_path(name)
        if not path.exists():
            write_records(name, [])
        elif path.stat().st_size == 0:
            write_records(name, [])

    users = read_records("users")
    first_run = not users
    if first_run:
        patient_user = _demo_user(
            "user-patient-demo", "Asha Devi", "9000000001", "patient", "RuralCare123!"
        )
        doctor_user = _demo_user(
            "user-doctor-demo", "Dr. Meera Rao", "9000000002", "doctor",
            "RuralCare123!", {"specialization": "General Medicine"},
        )
        hospital_user = _demo_user(
            "user-hospital-demo", "Seva Community Hospital", "9000000003",
            "hospital", "RuralCare123!",
        )
        district_hospital_user = _demo_user(
            "user-hospital-asha-demo", "Asha District Health Centre", "9000000005",
            "hospital", "RuralCare123!",
        )
        family_care_user = _demo_user(
            "user-hospital-janani-demo", "Janani Family Care Centre", "9000000006",
            "hospital", "RuralCare123!",
        )
        admin_user = _demo_user(
            "user-admin-demo", "RuralCare Admin", "9000000004", "admin", "RuralCare123!"
        )
        users = [
            patient_user, doctor_user, hospital_user, district_hospital_user,
            family_care_user, admin_user,
        ]
        write_records("users", users)

    hospitals = read_records("hospitals")
    if first_run and not hospitals:
        hospitals = [
            {
                "id": "hospital-seva-demo",
                "user_id": "user-hospital-demo",
                "name": "Seva Community Hospital",
                "address": "12 Market Road, Rampur",
                "village": "Rampur",
                "district": "Sehore",
                "state": "Madhya Pradesh",
                "contact": "07562-200101",
                "departments": ["General Medicine", "Pediatrics", "Cardiology"],
                "services": ["Outpatient consultation", "Basic laboratory", "ECG"],
                "facilities": ["Wheelchair access", "24-hour help desk"],
            },
            {
                "id": "hospital-asha-demo",
                "user_id": "user-hospital-asha-demo",
                "name": "Asha District Health Centre",
                "address": "4 Civil Lines, Sehore",
                "village": "Sehore",
                "district": "Sehore",
                "state": "Madhya Pradesh",
                "contact": "07562-200202",
                "departments": ["General Medicine", "Orthopedics", "Gynecology"],
                "services": ["Outpatient consultation", "X-ray", "Maternal health"],
                "facilities": ["Accessible entrance", "Pharmacy counter"],
            },
            {
                "id": "hospital-janani-demo",
                "user_id": "user-hospital-janani-demo",
                "name": "Janani Family Care Centre",
                "address": "8 Station Road, Ichhawar",
                "village": "Ichhawar",
                "district": "Sehore",
                "state": "Madhya Pradesh",
                "contact": "07561-200303",
                "departments": ["Pediatrics", "Gynecology", "General Medicine"],
                "services": ["Child health", "Maternal health", "Vaccination"],
                "facilities": ["Ramp access", "Waiting area"],
            },
        ]
        write_records("hospitals", hospitals)

    doctors = read_records("doctors")
    if first_run and not doctors:
        doctors = [{
            "id": "doctor-meera-demo",
            "user_id": "user-doctor-demo",
            "name": "Dr. Meera Rao",
            "specialization": "General Medicine",
            "hospital_id": "hospital-seva-demo",
            "contact": "9000000002",
            "availability": TIME_SLOTS,
        }]
        write_records("doctors", doctors)

    patients = read_records("patients")
    if first_run and not patients:
        patients = [{
            "id": "patient-asha-demo",
            "user_id": "user-patient-demo",
            "full_name": "Asha Devi",
            "age": 34,
            "gender": "Female",
            "mobile": "9000000001",
            "aadhaar": "999999990001",
            "village": "Rampur",
            "district": "Sehore",
            "state": "Madhya Pradesh",
            "doctor_id": "doctor-meera-demo",
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }]
        write_records("patients", patients)


def log_activity(actor, action):
    entries = read_records("activity")
    entries.append({
        "id": new_id(),
        "actor": actor,
        "action": action,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    })
    write_records("activity", entries[-500:])


def notify_user(user_id, message):
    notices = read_records("notifications")
    notices.append({
        "id": new_id(),
        "user_id": user_id,
        "message": message,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "read": False,
    })
    write_records("notifications", notices)


def save_patient_registration(user, patient):
    with DATA_LOCK:
        users = read_records("users")
        patients = read_records("patients")
        if any(account.get("mobile") == user["mobile"] for account in users):
            return "An account already uses that mobile number."
        if any(record.get("aadhaar") == patient["aadhaar"] for record in patients):
            return "An account already uses that Aadhaar number."
        previous_users = list(users)
        users.append(user)
        patients.append(patient)
        write_records("users", users)
        try:
            write_records("patients", patients)
        except DataStoreError:
            write_records("users", previous_users)
            raise
    return None


def save_appointment_if_available(appointment):
    with DATA_LOCK:
        appointments = read_records("appointments")
        conflict = any(
            item.get("status") != "cancelled"
            and item.get("date") == appointment["date"]
            and item.get("time") == appointment["time"]
            and (
                item.get("doctor_id") == appointment["doctor_id"]
                or item.get("patient_id") == appointment["patient_id"]
            )
            for item in appointments
        )
        if conflict:
            return False
        appointments.append(appointment)
        write_records("appointments", appointments)
    return True


def flash(kind, message):
    st.session_state["flash"] = (kind, message)


def show_flash():
    item = st.session_state.pop("flash", None)
    if item:
        getattr(st, item[0])(item[1])


def set_page(page):
    st.session_state["page"] = page
    if "guest_nav" in st.session_state:
        st.session_state["guest_nav"] = page


def safe_text(value):
    return str(value or "").strip()


def get_patient_for_user(user_id):
    return next((p for p in read_records("patients") if p.get("user_id") == user_id), None)


def get_doctor_for_user(user_id):
    return next((d for d in read_records("doctors") if d.get("user_id") == user_id), None)


def get_hospital_for_user(user_id):
    return next((h for h in read_records("hospitals") if h.get("user_id") == user_id), None)


def hospital_matches(hospital, query, specialty):
    query = query.casefold().strip()
    searchable = " ".join(
        safe_text(hospital.get(key))
        for key in ("name", "village", "district", "state", "address")
    ).casefold()
    if query and query not in searchable:
        return False
    if specialty != "Any specialization" and specialty not in hospital.get("departments", []):
        return False
    return True


def recommended_hospitals(specialty, location):
    hospitals = read_records("hospitals")
    location = location.casefold().strip()
    candidates = [
        h for h in hospitals
        if specialty in h.get("departments", [])
    ]
    return sorted(
        candidates,
        key=lambda h: (
            0 if location and location in " ".join(
                safe_text(h.get(key)) for key in ("village", "district", "state")
            ).casefold() else 1,
            safe_text(h.get("name")).casefold(),
        ),
    )


def chatbot_reply(message):
    text = safe_text(message).casefold()
    tokens = set(re.findall(r"[\w\u0900-\u097f]+", text))
    if not text:
        return "Ask me about appointments, referrals, common health terms, or finding a hospital."

    emergency_terms = {
        "emergency", "unconscious", "breathing", "chest", "bleeding", "severe",
        "बेहोश", "सांस", "आपातकाल", "खून",
    }
    if any(term in text for term in emergency_terms):
        return (
            "This may need urgent in-person help. Contact your local emergency service now "
            "(112 in India) or go to the nearest emergency department. I cannot assess "
            "emergencies in chat. / यह आपात स्थिति हो सकती है—तुरंत स्थानीय आपातकालीन "
            "सेवा (भारत में 112) से संपर्क करें।"
        )

    answers = [
        ({"appointment", "book", "booking", "अपॉइंटमेंट", "समय"}, 
         "To book: sign in as a patient, open **Book appointment**, choose a doctor, date "
         "and available time, then submit. Your saved appointments appear on your dashboard."),
        ({"referral", "refer", "रेफरल", "परामर्श"}, 
         "A referral is a request from a healthcare professional to visit a suitable service "
         "or specialist. Your doctor chooses and confirms the destination; track updates under "
         "**My referrals**. Recommendations assist the care team and do not make medical decisions."),
        ({"hospital", "nearby", "find", "अस्पताल", "नजदीक"}, 
         "Open **Find hospitals** and search by hospital name, village, district or city. "
         "You can filter by department. The listed hospitals and services are fictional demo "
         "records; contact a facility to verify current services and availability."),
        ({"referral", "appointment", "booking"}, 
         "Sign in and use the patient dashboard to view appointments and referral updates."),
    ]
    for keywords, answer in answers:
        if tokens.intersection(keywords) or any(word in text for word in keywords):
            return answer

    glossary = {
        "outpatient": "Outpatient care is a consultation or service where a person does not stay overnight.",
        "specialist": "A specialist is a qualified healthcare professional with focused training in an area of care.",
        "ecg": "An ECG (electrocardiogram) records the heart's electrical activity; a clinician interprets it.",
        "blood pressure": "Blood pressure describes the force of blood against artery walls. A clinician can explain what an individual reading means.",
        "टीकाकरण": "टीकाकरण (vaccination) कुछ संक्रमणों से बचाव में मदद करता है। स्थानीय स्वास्थ्यकर्मी से जानकारी लें।",
        "रेफरल": "रेफरल किसी स्वास्थ्यकर्मी द्वारा दूसरे उपयुक्त सेवा या विशेषज्ञ के पास भेजने का अनुरोध है।",
    }
    for term, definition in glossary.items():
        if term in text:
            return definition
    if any(word in text for word in ("नमस्ते", "स्वास्थ्य", "क्या", "कैसे")):
        return (
            "नमस्ते! मैं अपॉइंटमेंट, रेफरल और अस्पताल खोजने की प्रक्रिया समझा सकता हूँ। "
            "मैं रोग का निदान या दवा नहीं बता सकता; चिकित्सा आकलन के लिए योग्य स्वास्थ्यकर्मी से बात करें।"
        )
    if any(word in tokens for word in (
        "wellness", "healthy", "hygiene", "nutrition", "exercise", "prevention",
        "health", "सफाई", "पोषण",
    )):
        return (
            "General health awareness: regular handwashing, safe drinking water, balanced "
            "meals, routine activity and staying up to date with locally recommended "
            "vaccinations can support wellbeing. Ask a qualified health worker about "
            "advice for your circumstances."
        )
    return (
        "I can share general health education and explain RuralCare services, but I cannot "
        "diagnose symptoms or recommend medicines. For a medical assessment, please contact "
        "a qualified healthcare professional."
    )


def render_brand():
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@500;600;700;800&display=swap');
        html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
        .stApp { background: #f5f8f6; color: #173a32; }
        [data-testid="stSidebar"] { background: #eaf3ee; }
        h1, h2, h3 { font-family: 'Manrope', sans-serif; color: #173a32; }
        .hero { border-radius: 26px; padding: 3.2rem 3rem; color: white;
                background: linear-gradient(120deg,#145d4a,#1e8a68 65%,#77b98d);
                box-shadow: 0 16px 38px rgba(27,91,69,.15); }
        .hero h1 { color: white; font-size: 3.15rem; line-height: 1.1; margin: .2rem 0 1rem; }
        .hero p { color: #e9f6ef; font-size: 1.08rem; max-width: 700px; }
        .eyebrow { text-transform: uppercase; letter-spacing: .13em; font-weight: 700; font-size: .75rem; }
        .card { background: white; padding: 1.25rem 1.4rem; border-radius: 18px;
                border: 1px solid #e3eee8; height: 100%; }
        .muted { color: #60766d; }
        .demo-note { border-left: 4px solid #d59b37; background: #fff8e9; padding: .8rem 1rem;
                     border-radius: 8px; color: #66501c; }
        div.stButton > button[kind="primary"] { background: #18795b; border-color: #18795b; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_hospital_search():
    st.subheader("Find a care facility")
    st.markdown(
        '<div class="demo-note"><b>Demonstration directory:</b> Hospital records, contacts, '
        'services and facilities shown here are fictional examples. Availability is not real-time. '
        'Please contact a facility directly to verify details.</div>',
        unsafe_allow_html=True,
    )
    left, right = st.columns([2, 1])
    query = left.text_input("Hospital, village, district or city", key="hospital_query")
    specialty = right.selectbox("Medical specialization", ["Any specialization"] + SPECIALTIES)
    results = [h for h in read_records("hospitals") if hospital_matches(h, query, specialty)]
    if not results:
        st.info("No demo hospitals match those search filters.")
    for hospital in results:
        with st.container(border=True):
            col1, col2 = st.columns([3, 1])
            with col1:
                st.markdown("### {}".format(hospital.get("name", "Hospital")))
                st.write(hospital.get("address", ""))
                st.caption("{}, {}, {}".format(
                    hospital.get("village", ""), hospital.get("district", ""), hospital.get("state", "")
                ))
                st.write("**Departments:** {}".format(", ".join(hospital.get("departments", []))))
                st.write("**Medical services:** {}".format(", ".join(hospital.get("services", []))))
                st.write("**Facilities:** {}".format(", ".join(hospital.get("facilities", []))))
            with col2:
                st.metric("Contact", hospital.get("contact", "Not listed"))


def render_chatbot():
    st.subheader("RuralCare health information assistant")
    st.write(
        "Ask about common healthcare terms, appointments, referrals or finding a hospital. "
        "Supports basic English and Hindi prompts."
    )
    st.warning(
        "For general education only: this assistant does not diagnose conditions or prescribe "
        "medicines. Contact a qualified healthcare professional for medical assessment."
    )
    if "chat_messages" not in st.session_state:
        st.session_state["chat_messages"] = []
    for item in st.session_state["chat_messages"]:
        with st.chat_message(item["role"]):
            st.markdown(item["content"])
    prompt = st.chat_input("Type your question / अपना सवाल लिखें")
    if prompt:
        st.session_state["chat_messages"].append({"role": "user", "content": prompt})
        st.session_state["chat_messages"].append(
            {"role": "assistant", "content": chatbot_reply(prompt)}
        )
        st.rerun()


def render_home():
    st.markdown(
        """
        <div class="hero">
          <div class="eyebrow">💚 RuralCare AI · Care, closer to home</div>
          <h1>Better connections.<br>Healthier communities.</h1>
          <p>One simple place to discover nearby care, coordinate referrals and stay connected
          with your healthcare team — built with rural communities in mind.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.write("")
    c1, c2, c3 = st.columns(3)
    c1.button(
        "🏥 Find hospitals", width="stretch",
        on_click=set_page, args=("Find hospitals",),
    )
    c2.button(
        "🔐 Login / Register", type="primary", width="stretch",
        on_click=set_page, args=("Login / Register",),
    )
    c3.button(
        "💬 AI healthcare assistant", width="stretch",
        on_click=set_page, args=("AI assistant",),
    )

    st.markdown("## Welcome to RuralCare")
    st.write(
        "Getting the right care can mean a long journey. RuralCare helps patients, doctors and "
        "health facilities coordinate the next step with clearer information and fewer barriers."
    )
    st.markdown("### Care that keeps people at the centre")
    cols = st.columns(3)
    for col, icon, title, copy in [
        (cols[0], "🩺", "A connected care team", "Patients and care teams can follow appointments and referral updates."),
        (cols[1], "🌿", "Local discovery", "Explore a clearly labelled fictional directory of example facilities."),
        (cols[2], "🤝", "Human-led referrals", "Hospital suggestions support clinicians; qualified professionals make care decisions."),
    ]:
        with col:
            st.markdown(
                '<div class="card"><div style="font-size:2rem">{}</div><h3>{}</h3><p class="muted">{}</p></div>'.format(
                    icon, title, copy
                ),
                unsafe_allow_html=True,
            )

    st.markdown("## Our services")
    svc = st.columns(4)
    for col, icon, title in zip(
        svc, ["📍", "📅", "🔄", "💡"],
        ["Hospital search", "Appointments", "Referral coordination", "Health education"],
    ):
        with col:
            st.markdown(
                '<div class="card"><div style="font-size:1.8rem">{}</div><b>{}</b></div>'.format(icon, title),
                unsafe_allow_html=True,
            )
    st.markdown("## How it works")
    st.markdown(
        "1. **Create an account** or sign in with your role.  \n"
        "2. **Find care** or book a time with an available doctor.  \n"
        "3. **Coordinate referrals** with your care team and follow status updates."
    )
    st.markdown("## About RuralCare")
    st.write(
        "RuralCare is a demonstration project exploring practical digital coordination for "
        "rural healthcare access. It is not a medical provider, emergency service, or live "
        "hospital availability system. Demonstration accounts and records are fictional."
    )
    st.markdown("## Contact")
    st.write("Project support: **hello@ruralcare.example** · Demonstration only")
    st.caption("If someone may be in immediate danger, contact local emergency services.")


def render_auth():
    st.title("Welcome to RuralCare")
    login_tab, register_tab = st.tabs(["Sign in", "Create patient account"])
    with login_tab:
        with st.form("login_form"):
            mobile = st.text_input("Registered mobile number", max_chars=10)
            password = st.text_input("Password", type="password")
            submit = st.form_submit_button("Sign in", type="primary", width="stretch")
        if submit:
            with DATA_LOCK:
                users = read_records("users")
                user = next((u for u in users if u.get("mobile") == mobile.strip()), None)
                if user and verify_password(password, user.get("password_hash", "")):
                    st.session_state["user"] = {
                        "id": user["id"], "name": user.get("name", ""), "role": user.get("role", "")
                    }
                    log_activity(user.get("role", "user"), "Signed in")
                    st.session_state["page"] = "Dashboard"
                    st.rerun()
            st.error("The mobile number or password is not correct.")
    with register_tab:
        st.caption("Patient self-registration is available. Doctor, hospital and admin accounts are managed separately.")
        with st.form("register_form"):
            name = st.text_input("Full name")
            age = st.number_input("Age", min_value=1, max_value=120, value=25)
            gender = st.selectbox("Gender", GENDERS)
            mobile = st.text_input("Mobile number", max_chars=10)
            aadhaar = st.text_input("Aadhaar number (12 digits)", max_chars=12)
            village = st.text_input("Village")
            district = st.text_input("District")
            state = st.text_input("State")
            password = st.text_input("Password (at least 8 characters)", type="password")
            confirm = st.text_input("Confirm password", type="password")
            submitted = st.form_submit_button("Create patient account", type="primary")
        if submitted:
            errors = []
            if len(name.strip()) < 2:
                errors.append("Enter your full name.")
            if not re.fullmatch(r"[6-9]\d{9}", mobile.strip()):
                errors.append("Enter a valid 10-digit Indian mobile number.")
            if not re.fullmatch(r"\d{12}", aadhaar.strip()):
                errors.append("Aadhaar number must contain 12 digits.")
            if not all(value.strip() for value in (village, district, state)):
                errors.append("Village, district and state are required.")
            if len(password) < 8:
                errors.append("Choose a password with at least 8 characters.")
            if password != confirm:
                errors.append("Passwords do not match.")
            if errors:
                for error in errors:
                    st.error(error)
            else:
                user_id = new_id()
                patient_id = new_id()
                doctors = read_records("doctors")
                doctor_id = doctors[0]["id"] if doctors else ""
                user = {
                    "id": user_id, "name": name.strip(), "mobile": mobile.strip(),
                    "role": "patient", "password_hash": hash_password(password),
                    "created_at": datetime.now().isoformat(timespec="seconds"),
                }
                patient = {
                    "id": patient_id, "user_id": user_id, "full_name": name.strip(),
                    "age": int(age), "gender": gender, "mobile": mobile.strip(),
                    "aadhaar": aadhaar.strip(), "village": village.strip(),
                    "district": district.strip(), "state": state.strip(),
                    "doctor_id": doctor_id,
                    "created_at": datetime.now().isoformat(timespec="seconds"),
                }
                duplicate_error = save_patient_registration(user, patient)
                if duplicate_error:
                    st.error(duplicate_error)
                    return
                log_activity("patient", "Created patient account")
                flash("success", "Your account has been created. You can now sign in.")
                st.rerun()


def render_patient_dashboard(user):
    patient = get_patient_for_user(user["id"])
    if not patient:
        st.error("Your patient profile could not be found. Please contact the system administrator.")
        return
    st.title("Your care dashboard")
    st.subheader("Welcome, {}".format(patient.get("full_name", user["name"])))
    notices = [n for n in read_records("notifications") if n.get("user_id") == user["id"]]
    if notices:
        with st.expander("🔔 Notifications ({})".format(len(notices)), expanded=True):
            for notice in reversed(notices[-8:]):
                st.write("• {}  _{}_".format(notice.get("message", ""), notice.get("created_at", "")[:10]))
    with st.container(border=True):
        st.markdown("### Your profile")
        st.write(
            "**Age:** {} · **Gender:** {} · **Mobile:** {}  \n"
            "**Location:** {}, {}, {}  \n**Aadhaar:** •••• •••• {}".format(
                patient.get("age", ""), patient.get("gender", ""), patient.get("mobile", ""),
                patient.get("village", ""), patient.get("district", ""), patient.get("state", ""),
                safe_text(patient.get("aadhaar"))[-4:],
            )
        )
    appointments = [a for a in read_records("appointments") if a.get("patient_id") == patient["id"]]
    referrals = [r for r in read_records("referrals") if r.get("patient_id") == patient["id"]]
    hospitals = {h["id"]: h for h in read_records("hospitals")}
    doctors = {d["id"]: d for d in read_records("doctors")}
    today = date.today().isoformat()
    upcoming = [a for a in appointments if a.get("date", "") >= today]
    prior = [a for a in appointments if a.get("date", "") < today]
    a, b, c = st.columns(3)
    a.metric("Upcoming appointments", len(upcoming))
    b.metric("Previous appointments", len(prior))
    c.metric("Referrals", len(referrals))
    st.markdown("### Appointments")
    if appointments:
        rows = []
        for item in sorted(appointments, key=lambda x: (x.get("date", ""), x.get("time", ""))):
            doctor = doctors.get(item.get("doctor_id"), {})
            rows.append({
                "Date": item.get("date", ""), "Time": item.get("time", ""),
                "Doctor": doctor.get("name", "Care team"), "Status": item.get("status", "booked"),
            })
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    else:
        st.info("No appointments yet. Use **Book appointment** to request a visit.")
    st.markdown("### Referral progress")
    if referrals:
        for item in sorted(referrals, key=lambda x: x.get("created_at", ""), reverse=True):
            hospital = hospitals.get(item.get("hospital_id"), {})
            st.markdown(
                "- **{}** · {} · **{}** — {}".format(
                    item.get("specialty", ""), hospital.get("name", "Hospital not assigned"),
                    item.get("status", "pending").title(), item.get("updated_at", "")[:10],
                )
            )
    else:
        st.info("Your care team has not created a referral yet.")


def render_profile(user):
    patient = get_patient_for_user(user["id"])
    if not patient:
        st.error("Your patient profile could not be found.")
        return
    st.title("Update your profile")
    st.caption("Aadhaar and account role cannot be changed here. Your Aadhaar number is never shown in full.")
    with st.form("profile_form"):
        name = st.text_input("Full name", value=patient.get("full_name", ""))
        age = st.number_input("Age", 1, 120, int(patient.get("age", 25)))
        gender = st.selectbox(
            "Gender", GENDERS,
            index=GENDERS.index(patient["gender"]) if patient.get("gender") in GENDERS else 0,
        )
        mobile = st.text_input("Mobile number", value=patient.get("mobile", ""), max_chars=10)
        village = st.text_input("Village", value=patient.get("village", ""))
        district = st.text_input("District", value=patient.get("district", ""))
        state = st.text_input("State", value=patient.get("state", ""))
        submitted = st.form_submit_button("Save profile changes", type="primary")
    if submitted:
        if len(name.strip()) < 2 or not re.fullmatch(r"[6-9]\d{9}", mobile.strip()):
            st.error("Enter a name and a valid 10-digit Indian mobile number.")
            return
        if not all(value.strip() for value in (village, district, state)):
            st.error("Village, district and state are required.")
            return
        if any(u.get("mobile") == mobile.strip() and u.get("id") != user["id"] for u in read_records("users")):
            st.error("That mobile number is already in use.")
            return
        patients = read_records("patients")
        for item in patients:
            if item["id"] == patient["id"]:
                item.update({
                    "full_name": name.strip(), "age": int(age), "gender": gender,
                    "mobile": mobile.strip(), "village": village.strip(),
                    "district": district.strip(), "state": state.strip(),
                })
        users = read_records("users")
        for item in users:
            if item["id"] == user["id"]:
                item.update({"name": name.strip(), "mobile": mobile.strip()})
        write_records("patients", patients)
        write_records("users", users)
        st.session_state["user"]["name"] = name.strip()
        log_activity("patient", "Updated permitted profile information")
        flash("success", "Your profile has been updated.")
        st.rerun()


def render_appointments(user):
    patient = get_patient_for_user(user["id"])
    st.title("Book an appointment")
    doctors = read_records("doctors")
    if not doctors:
        st.info("No doctors are listed yet.")
        return
    if not patient:
        st.error("Appointment booking is available to patient accounts.")
        return
    doctor_ids = {d["id"]: d for d in doctors}
    with st.form("appointment_form"):
        doctor_id = st.selectbox(
            "Choose a doctor",
            list(doctor_ids),
            format_func=lambda key: "{} · {}".format(
                doctor_ids[key].get("name", "Doctor"), doctor_ids[key].get("specialization", "")
            ),
        )
        appointment_date = st.date_input("Appointment date", min_value=date.today())
        time_slot = st.selectbox("Available time", TIME_SLOTS)
        submitted = st.form_submit_button("Book appointment", type="primary")
    if submitted:
        appointment = {
            "id": new_id(), "patient_id": patient["id"], "doctor_id": doctor_id,
            "date": appointment_date.isoformat(), "time": time_slot, "status": "booked",
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }
        if not save_appointment_if_available(appointment):
            st.error("That time conflicts with an existing booking. Please choose another slot.")
        else:
            doctor = doctor_ids[doctor_id]
            notify_user(doctor["user_id"], "A new appointment has been booked for {}.".format(appointment_date))
            log_activity("patient", "Booked an appointment")
            flash("success", "Appointment booked for {} at {}.".format(appointment_date, time_slot))
            st.rerun()


def render_doctor_dashboard(user):
    doctor = get_doctor_for_user(user["id"])
    if not doctor:
        st.error("Your doctor profile could not be found.")
        return
    st.title("Doctor dashboard")
    st.subheader("Welcome, {}".format(doctor.get("name", user["name"])))
    st.markdown(
        "**Specialization:** {} · **Contact:** {}".format(
            doctor.get("specialization", ""), doctor.get("contact", "")
        )
    )
    patients = [p for p in read_records("patients") if p.get("doctor_id") == doctor["id"]]
    appointments = [a for a in read_records("appointments") if a.get("doctor_id") == doctor["id"]]
    referrals = [r for r in read_records("referrals") if r.get("doctor_id") == doctor["id"]]
    c1, c2, c3 = st.columns(3)
    c1.metric("Assigned patients", len(patients))
    c2.metric("Appointments", len(appointments))
    c3.metric("Referrals", len(referrals))
    st.markdown("### Assigned patients")
    if patients:
        st.dataframe(pd.DataFrame([
            {
                "Patient": p.get("full_name", ""),
                "Age": p.get("age", ""),
                "Village": p.get("village", ""),
                "District": p.get("district", ""),
            } for p in patients
        ]), hide_index=True, width="stretch")
    else:
        st.info("No patients are assigned to your care yet.")
    st.markdown("### Upcoming appointments")
    patient_names = {p["id"]: p.get("full_name", "Patient") for p in read_records("patients")}
    upcoming = [a for a in appointments if a.get("date", "") >= date.today().isoformat()]
    if upcoming:
        st.dataframe(pd.DataFrame([
            {
                "Date": a.get("date", ""), "Time": a.get("time", ""),
                "Patient": patient_names.get(a.get("patient_id"), "Patient"),
                "Status": a.get("status", "booked"),
            } for a in upcoming
        ]), hide_index=True, width="stretch")
    else:
        st.info("There are no upcoming appointments.")
    st.markdown("### Recent consultation notes")
    noted = [a for a in appointments if a.get("notes")]
    for appointment in noted[-5:]:
        st.write("**{} · {}** — {}".format(
            patient_names.get(appointment.get("patient_id"), "Patient"),
            appointment.get("date", ""), appointment.get("notes"),
        ))


def render_doctor_referrals(user):
    doctor = get_doctor_for_user(user["id"])
    if not doctor:
        st.error("Your doctor profile could not be found.")
        return
    st.title("Referral coordination")
    patients = [p for p in read_records("patients") if p.get("doctor_id") == doctor["id"]]
    if not patients:
        st.info("You need an assigned patient before creating a referral.")
        return
    st.write(
        "Hospital matches are suggestions based on listed department and location. Review "
        "the facility details and confirm a destination; recommendations do not make medical decisions."
    )
    patient_map = {p["id"]: p for p in patients}
    with st.form("referral_form"):
        patient_id = st.selectbox(
            "Patient", list(patient_map),
            format_func=lambda key: "{} · {}, {}".format(
                patient_map[key].get("full_name", ""), patient_map[key].get("village", ""),
                patient_map[key].get("district", ""),
            ),
        )
        specialty = st.selectbox("Required specialization", SPECIALTIES)
        urgency = st.selectbox("Referral urgency", ["Routine", "Soon", "Urgent"])
        location = st.text_input("Preferred location", value=patient_map[patient_id].get("district", ""))
        recommendation_button = st.form_submit_button("Show suitable hospitals")
    if recommendation_button:
        st.session_state["referral_recommendations"] = {
            "patient_id": patient_id, "specialty": specialty, "urgency": urgency,
            "hospitals": [h["id"] for h in recommended_hospitals(specialty, location)],
        }
    recommendations = st.session_state.get("referral_recommendations")
    if recommendations and recommendations.get("hospitals"):
        hospital_map = {h["id"]: h for h in read_records("hospitals")}
        eligible = [
            hospital_map[key] for key in recommendations["hospitals"] if key in hospital_map
        ]
        st.markdown("#### Review recommendations")
        for hospital in eligible:
            st.markdown("- **{}** · {} · {} · {}".format(
                hospital["name"], hospital.get("district", ""),
                ", ".join(hospital.get("departments", [])), hospital.get("contact", ""),
            ))
        with st.form("confirm_referral_form"):
            hospital_id = st.selectbox(
                "Doctor-confirmed destination", [h["id"] for h in eligible],
                format_func=lambda key: "{} · {}".format(
                    hospital_map[key]["name"], hospital_map[key].get("address", "")
                ),
            )
            notes = st.text_area("Referral context for the receiving facility (avoid unnecessary sensitive details)")
            confirmed = st.form_submit_button("Confirm and send referral", type="primary")
        if confirmed:
            referrals = read_records("referrals")
            referral = {
                "id": new_id(), "patient_id": recommendations["patient_id"],
                "doctor_id": doctor["id"], "hospital_id": hospital_id,
                "specialty": recommendations["specialty"],
                "urgency": recommendations["urgency"], "status": "pending",
                "notes": notes.strip(), "status_reason": "",
                "created_at": datetime.now().isoformat(timespec="seconds"),
                "updated_at": datetime.now().isoformat(timespec="seconds"),
            }
            referrals.append(referral)
            write_records("referrals", referrals)
            patient = patient_map[referral["patient_id"]]
            hospital = hospital_map[hospital_id]
            notify_user(patient["user_id"], "A {} referral was sent to {}.".format(
                referral["urgency"].lower(), hospital["name"]
            ))
            if hospital.get("user_id"):
                notify_user(hospital["user_id"], "A new patient referral is awaiting review.")
            log_activity("doctor", "Created a patient referral")
            st.session_state.pop("referral_recommendations", None)
            flash("success", "Referral created and sent to {}.".format(hospital["name"]))
            st.rerun()
    elif recommendations:
        st.info("No listed hospitals match this specialty. Try another location or specialty.")
    st.markdown("### Referral status tracking")
    doctor_referrals = [r for r in read_records("referrals") if r.get("doctor_id") == doctor["id"]]
    hospital_names = {h["id"]: h["name"] for h in read_records("hospitals")}
    names = {p["id"]: p.get("full_name", "Patient") for p in patients}
    if doctor_referrals:
        st.dataframe(pd.DataFrame([
            {
                "Patient": names.get(r.get("patient_id"), "Patient"),
                "Specialty": r.get("specialty", ""),
                "Hospital": hospital_names.get(r.get("hospital_id"), ""),
                "Urgency": r.get("urgency", ""), "Status": r.get("status", "").title(),
                "Updated": r.get("updated_at", "")[:10],
            } for r in doctor_referrals
        ]), hide_index=True, width="stretch")
        pending_referrals = [r for r in doctor_referrals if r.get("status") == "pending"]
        if pending_referrals:
            st.markdown("### Update a pending referral")
            referral_map = {r["id"]: r for r in pending_referrals}
            referral_id = st.selectbox(
                "Referral to update",
                list(referral_map),
                format_func=lambda key: "{} · {}".format(
                    names.get(referral_map[key].get("patient_id"), "Patient"),
                    referral_map[key].get("specialty", ""),
                ),
            )
            current_referral = referral_map[referral_id]
            referral_patient = patient_map.get(current_referral.get("patient_id"), {})
            options = recommended_hospitals(
                current_referral.get("specialty", ""),
                referral_patient.get("district", ""),
            )
            current_hospital_id = current_referral.get("hospital_id")
            if current_hospital_id in hospital_names and all(
                item["id"] != current_hospital_id for item in options
            ):
                options.append(next(
                    h for h in read_records("hospitals") if h["id"] == current_hospital_id
                ))
            with st.form("update_referral_form"):
                updated_hospital = st.selectbox(
                    "Confirmed hospital",
                    [item["id"] for item in options],
                    index=(
                        [item["id"] for item in options].index(current_hospital_id)
                        if current_hospital_id in [item["id"] for item in options] else 0
                    ),
                    format_func=lambda key: "{} · {}".format(
                        hospital_names.get(key, "Hospital"),
                        next((h.get("address", "") for h in options if h["id"] == key), ""),
                    ),
                )
                urgency_options = ["Routine", "Soon", "Urgent"]
                current_urgency = current_referral.get("urgency", "Routine")
                updated_urgency = st.selectbox(
                    "Updated urgency", urgency_options,
                    index=urgency_options.index(current_urgency)
                    if current_urgency in urgency_options else 0,
                )
                updated_notes = st.text_area(
                    "Updated referral context",
                    value=current_referral.get("notes", ""),
                )
                save_update = st.form_submit_button("Save referral changes")
            if save_update:
                with DATA_LOCK:
                    records = read_records("referrals")
                    target = next(
                        (r for r in records if r.get("id") == referral_id), None
                    )
                    if not target or target.get("doctor_id") != doctor["id"] or target.get("status") != "pending":
                        st.error("This referral is no longer available for editing.")
                    else:
                        target.update({
                            "hospital_id": updated_hospital,
                            "urgency": updated_urgency,
                            "notes": updated_notes.strip(),
                            "updated_at": datetime.now().isoformat(timespec="seconds"),
                        })
                        write_records("referrals", records)
                        notify_user(
                            referral_patient.get("user_id"),
                            "Your pending referral details were updated by your doctor.",
                        )
                        new_hospital = next(
                            h for h in options if h["id"] == updated_hospital
                        )
                        if new_hospital.get("user_id"):
                            notify_user(
                                new_hospital["user_id"],
                                "A patient referral is awaiting review.",
                            )
                        log_activity("doctor", "Updated a pending referral")
                        flash("success", "Referral details updated.")
                        st.rerun()
    else:
        st.info("No referrals created.")


def render_doctor_appointments(user):
    doctor = get_doctor_for_user(user["id"])
    if not doctor:
        st.error("Your doctor profile could not be found.")
        return
    st.title("Appointment management")
    appointments = [a for a in read_records("appointments") if a.get("doctor_id") == doctor["id"]]
    patients = {p["id"]: p for p in read_records("patients")}
    if not appointments:
        st.info("No appointments are booked.")
        return
    for item in sorted(appointments, key=lambda x: (x.get("date", ""), x.get("time", ""))):
        patient = patients.get(item.get("patient_id"), {})
        with st.container(border=True):
            st.write("**{}** · {} at {} · {}".format(
                patient.get("full_name", "Patient"), item.get("date", ""), item.get("time", ""),
                item.get("status", "booked").title(),
            ))
            with st.form("notes_{}".format(item["id"])):
                note = st.text_area(
                    "Consultation notes (visible to the care team)",
                    value=item.get("notes", ""), key="note_{}".format(item["id"]),
                )
                status = st.selectbox(
                    "Appointment status", ["booked", "completed", "cancelled"],
                    index=["booked", "completed", "cancelled"].index(
                        item.get("status", "booked")
                    ) if item.get("status", "booked") in ["booked", "completed", "cancelled"] else 0,
                    key="status_{}".format(item["id"]),
                )
                submitted = st.form_submit_button("Save appointment update")
            if submitted:
                all_appointments = read_records("appointments")
                for entry in all_appointments:
                    if entry["id"] == item["id"]:
                        entry.update({"notes": note.strip(), "status": status})
                write_records("appointments", all_appointments)
                log_activity("doctor", "Updated appointment and consultation notes")
                flash("success", "Appointment information saved.")
                st.rerun()


def render_hospital_dashboard(user):
    hospital = get_hospital_for_user(user["id"])
    if not hospital:
        st.error("Your hospital profile could not be found.")
        return
    st.title("Hospital dashboard")
    st.subheader(hospital.get("name", user["name"]))
    st.write("**Address:** {} · {}, {}".format(
        hospital.get("address", ""), hospital.get("district", ""), hospital.get("state", "")
    ))
    st.write("**Contact:** {}".format(hospital.get("contact", "")))
    st.write("**Departments:** {}".format(", ".join(hospital.get("departments", []))))
    st.write("**Services:** {}".format(", ".join(hospital.get("services", []))))
    referrals = [r for r in read_records("referrals") if r.get("hospital_id") == hospital["id"]]
    st.metric("Incoming referrals", len(referrals))
    st.markdown("### Incoming patient referrals")
    patients = {p["id"]: p for p in read_records("patients")}
    for referral in sorted(referrals, key=lambda x: x.get("created_at", ""), reverse=True):
        patient = patients.get(referral.get("patient_id"), {})
        with st.container(border=True):
            st.markdown("**{}** · {} · {} urgency".format(
                patient.get("full_name", "Patient"), referral.get("specialty", ""),
                referral.get("urgency", "Routine").lower(),
            ))
            st.caption("Current status: {} · Updated {}".format(
                referral.get("status", "pending").title(), referral.get("updated_at", "")[:16]
            ))
            if referral.get("notes"):
                st.write("Referral context: {}".format(referral["notes"]))
            with st.form("referral_status_{}".format(referral["id"])):
                initial = referral.get("status", "pending")
                new_status = st.selectbox(
                    "Update status", REFERRAL_STATUSES,
                    index=REFERRAL_STATUSES.index(initial) if initial in REFERRAL_STATUSES else 0,
                    key="ref_status_{}".format(referral["id"]),
                )
                reason = st.text_input(
                    "Reason (required when rejecting)",
                    value=referral.get("status_reason", ""),
                    key="ref_reason_{}".format(referral["id"]),
                )
                submitted = st.form_submit_button("Save referral status")
            if submitted:
                if new_status == "rejected" and not reason.strip():
                    st.error("Please provide a reason when rejecting a referral.")
                    continue
                records = read_records("referrals")
                for item in records:
                    if item["id"] == referral["id"]:
                        item.update({
                            "status": new_status, "status_reason": reason.strip(),
                            "updated_at": datetime.now().isoformat(timespec="seconds"),
                        })
                write_records("referrals", records)
                notify_user(patient.get("user_id"), "Your referral status is now {}.".format(new_status))
                log_activity("hospital", "Updated referral status to {}".format(new_status))
                flash("success", "Referral status updated.")
                st.rerun()
    if not referrals:
        st.info("There are no incoming referrals at this time.")


def render_admin_dashboard():
    st.title("Administration overview")
    counts = {
        "Registered patients": len(read_records("patients")),
        "Doctors": len(read_records("doctors")),
        "Hospitals": len(read_records("hospitals")),
        "Appointments": len(read_records("appointments")),
        "Referrals": len(read_records("referrals")),
        "Pending referrals": sum(1 for r in read_records("referrals") if r.get("status") == "pending"),
        "Completed referrals": sum(1 for r in read_records("referrals") if r.get("status") == "completed"),
    }
    cols = st.columns(4)
    for index, (label, value) in enumerate(counts.items()):
        cols[index % 4].metric(label, value)
    st.markdown("### System activity")
    referrals = read_records("referrals")
    status_counts = pd.Series(
        [r.get("status", "pending").title() for r in referrals],
        dtype="string",
    ).value_counts()
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.6))
    axes[0].bar(list(counts)[:5], list(counts.values())[:5], color="#238263")
    axes[0].set_title("Saved records")
    axes[0].tick_params(axis="x", labelrotation=25)
    if len(status_counts):
        axes[1].pie(status_counts.values, labels=status_counts.index, autopct="%1.0f%%", startangle=90)
        axes[1].set_title("Referral statuses")
    else:
        axes[1].text(.5, .5, "No referrals yet", ha="center", va="center")
        axes[1].set_axis_off()
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)
    st.caption("All counts and charts are calculated from the current JSON records.")


def admin_delete_patient():
    patients = read_records("patients")
    if not patients:
        st.info("No patients to manage.")
        return
    patient_map = {p["id"]: p for p in patients}
    with st.form("delete_patient_form"):
        patient_id = st.selectbox(
            "Patient record",
            list(patient_map),
            format_func=lambda key: "{} · {}, {}".format(
                patient_map[key].get("full_name", ""), patient_map[key].get("village", ""),
                patient_map[key].get("district", ""),
            ),
        )
        confirmed = st.checkbox("I understand this permanently removes the patient and linked records.")
        submit = st.form_submit_button("Delete patient record", type="secondary")
    if submit:
        if not confirmed:
            st.error("Confirm the deletion before continuing.")
            return
        target = patient_map[patient_id]
        write_records("patients", [p for p in patients if p["id"] != patient_id])
        write_records("users", [u for u in read_records("users") if u["id"] != target["user_id"]])
        write_records("appointments", [
            a for a in read_records("appointments") if a.get("patient_id") != patient_id
        ])
        write_records("referrals", [
            r for r in read_records("referrals") if r.get("patient_id") != patient_id
        ])
        write_records("notifications", [
            n for n in read_records("notifications") if n.get("user_id") != target["user_id"]
        ])
        log_activity("admin", "Removed a patient record and linked records")
        flash("success", "Patient and linked records were deleted.")
        st.rerun()


def render_admin_patients():
    st.title("Manage patients")
    patients = read_records("patients")
    if patients:
        st.dataframe(pd.DataFrame([
            {
                "Name": p.get("full_name", ""), "Age": p.get("age", ""),
                "Gender": p.get("gender", ""), "Mobile": p.get("mobile", ""),
                "Village": p.get("village", ""), "District": p.get("district", ""),
                "Aadhaar": "••••••••" + safe_text(p.get("aadhaar"))[-4:],
            } for p in patients
        ]), hide_index=True, width="stretch")
    admin_delete_patient()


def render_admin_doctors():
    st.title("Manage doctors")
    doctors = read_records("doctors")
    if doctors:
        st.dataframe(pd.DataFrame([
            {"Name": d.get("name", ""), "Specialization": d.get("specialization", ""),
             "Contact": d.get("contact", "")} for d in doctors
        ]), hide_index=True, width="stretch")
    st.markdown("### Add a doctor account")
    with st.form("add_doctor_form"):
        name = st.text_input("Doctor name")
        mobile = st.text_input("Doctor mobile", max_chars=10)
        specialty = st.selectbox("Specialization", SPECIALTIES)
        password = st.text_input("Temporary password (8+ characters)", type="password")
        submit = st.form_submit_button("Create doctor account")
    if submit:
        users = read_records("users")
        if len(name.strip()) < 2 or not re.fullmatch(r"[6-9]\d{9}", mobile.strip()):
            st.error("Enter a name and valid 10-digit mobile.")
        elif len(password) < 8:
            st.error("Password must contain at least 8 characters.")
        elif any(u.get("mobile") == mobile.strip() for u in users):
            st.error("That mobile number is already registered.")
        else:
            user_id, doctor_id = new_id(), new_id()
            users.append({
                "id": user_id, "name": name.strip(), "mobile": mobile.strip(), "role": "doctor",
                "password_hash": hash_password(password),
                "created_at": datetime.now().isoformat(timespec="seconds"),
            })
            doctors.append({
                "id": doctor_id, "user_id": user_id, "name": name.strip(),
                "specialization": specialty, "hospital_id": "", "contact": mobile.strip(),
                "availability": TIME_SLOTS,
            })
            write_records("users", users)
            write_records("doctors", doctors)
            log_activity("admin", "Created a doctor account")
            flash("success", "Doctor account created.")
            st.rerun()


def render_admin_hospitals():
    st.title("Manage hospitals")
    hospitals = read_records("hospitals")
    if hospitals:
        st.dataframe(pd.DataFrame([
            {
                "Hospital": h.get("name", ""), "Address": h.get("address", ""),
                "District": h.get("district", ""), "Contact": h.get("contact", ""),
                "Departments": ", ".join(h.get("departments", [])),
            } for h in hospitals
        ]), hide_index=True, width="stretch")
    st.caption("Directory entries are demonstration records, not real-time service listings.")
    st.markdown("### Add a hospital and hospital login")
    with st.form("add_hospital_form"):
        name = st.text_input("Hospital name")
        address = st.text_input("Address")
        village = st.text_input("Village / city")
        district = st.text_input("District")
        state = st.text_input("State")
        contact = st.text_input("Contact number")
        departments = st.multiselect("Departments", SPECIALTIES)
        services = st.text_input("Services (comma separated)")
        facilities = st.text_input("Facilities (comma separated)")
        mobile = st.text_input("Hospital login mobile (10 digits)", max_chars=10)
        password = st.text_input("Initial password (8+ characters)", type="password")
        submit = st.form_submit_button("Add hospital")
    if submit:
        users = read_records("users")
        if not name.strip() or not all(v.strip() for v in (address, village, district, state, contact)):
            st.error("Complete the hospital name, address, location and contact fields.")
        elif not departments:
            st.error("Select at least one department.")
        elif not re.fullmatch(r"[6-9]\d{9}", mobile.strip()) or len(password) < 8:
            st.error("Enter a valid login mobile and a password of at least 8 characters.")
        elif any(u.get("mobile") == mobile.strip() for u in users):
            st.error("That mobile number is already registered.")
        else:
            user_id, hospital_id = new_id(), new_id()
            users.append({
                "id": user_id, "name": name.strip(), "mobile": mobile.strip(), "role": "hospital",
                "password_hash": hash_password(password),
                "created_at": datetime.now().isoformat(timespec="seconds"),
            })
            hospitals.append({
                "id": hospital_id, "user_id": user_id, "name": name.strip(),
                "address": address.strip(), "village": village.strip(), "district": district.strip(),
                "state": state.strip(), "contact": contact.strip(), "departments": departments,
                "services": [s.strip() for s in services.split(",") if s.strip()],
                "facilities": [s.strip() for s in facilities.split(",") if s.strip()],
            })
            write_records("users", users)
            write_records("hospitals", hospitals)
            log_activity("admin", "Added a hospital and its login account")
            flash("success", "Hospital record and login created.")
            st.rerun()


def render_admin_records(page):
    st.title(page)
    name = {
        "All appointments": "appointments",
        "All referrals": "referrals",
    }[page]
    records = read_records(name)
    if not records:
        st.info("There are no saved {} yet.".format(name))
        return
    patients = {p["id"]: p.get("full_name", "Patient") for p in read_records("patients")}
    doctors = {d["id"]: d.get("name", "Doctor") for d in read_records("doctors")}
    hospitals = {h["id"]: h.get("name", "Hospital") for h in read_records("hospitals")}
    rows = []
    for item in records:
        row = dict(item)
        row["patient"] = patients.get(item.get("patient_id"), "")
        row["doctor"] = doctors.get(item.get("doctor_id"), "")
        row["hospital"] = hospitals.get(item.get("hospital_id"), "")
        row.pop("patient_id", None)
        row.pop("doctor_id", None)
        row.pop("hospital_id", None)
        row.pop("notes", None)
        rows.append(row)
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


def render_activity():
    st.title("System activity")
    rows = read_records("activity")
    if rows:
        st.dataframe(pd.DataFrame([
            {"Time": row.get("timestamp", ""), "Role": row.get("actor", ""),
             "Activity": row.get("action", "")}
            for row in reversed(rows[-200:])
        ]), hide_index=True, width="stretch")
    else:
        st.info("No activity has been recorded yet.")


def run_app():
    render_brand()
    try:
        initialize_data()
    except DataStoreError as exc:
        st.error("RuralCare cannot safely open its data: {}".format(exc))
        st.info("Back up the affected file and restore it as a valid JSON list before restarting.")
        st.stop()
    show_flash()
    user = st.session_state.get("user")
    role_pages = {
        "patient": ["Dashboard", "Find hospitals", "Book appointment", "AI assistant", "My profile"],
        "doctor": ["Dashboard", "Referrals", "Appointments", "Find hospitals"],
        "hospital": ["Dashboard", "Incoming referrals"],
        "admin": [
            "Dashboard", "Patients", "Doctors", "Hospitals",
            "All appointments", "All referrals", "Activity",
        ],
    }
    if user:
        pages = role_pages.get(user.get("role"), ["Dashboard"])
        with st.sidebar:
            st.markdown("## 💚 RuralCare")
            st.caption("{} · {}".format(user.get("name", ""), user.get("role", "").title()))
            selected = st.selectbox(
                "Go to", pages,
                index=pages.index(st.session_state.get("page"))
                if st.session_state.get("page") in pages else 0,
                key="nav_select",
            )
            if selected != st.session_state.get("page"):
                st.session_state["page"] = selected
            if st.button("Sign out", width="stretch"):
                log_activity(user.get("role", "user"), "Signed out")
                st.session_state.pop("user", None)
                st.session_state["page"] = "Home"
                if "guest_nav" in st.session_state:
                    st.session_state["guest_nav"] = "Home"
                st.rerun()
            st.markdown("---")
            st.caption("Fictional demo directory · Not real-time availability")
        page = st.session_state.get("page", "Dashboard")
        if page == "Dashboard" and user["role"] == "patient":
            render_patient_dashboard(user)
        elif page == "Dashboard" and user["role"] == "doctor":
            render_doctor_dashboard(user)
        elif page == "Dashboard" and user["role"] == "hospital":
            render_hospital_dashboard(user)
        elif page == "Dashboard" and user["role"] == "admin":
            render_admin_dashboard()
        elif page == "Find hospitals":
            render_hospital_search()
        elif page == "Book appointment":
            render_appointments(user)
        elif page == "AI assistant":
            render_chatbot()
        elif page == "My profile":
            render_profile(user)
        elif page == "Referrals":
            render_doctor_referrals(user)
        elif page == "Appointments":
            render_doctor_appointments(user)
        elif page == "Incoming referrals":
            render_hospital_dashboard(user)
        elif page == "Patients":
            render_admin_patients()
        elif page == "Doctors":
            render_admin_doctors()
        elif page == "Hospitals":
            render_admin_hospitals()
        elif page in ("All appointments", "All referrals"):
            render_admin_records(page)
        elif page == "Activity":
            render_activity()
        return

    with st.sidebar:
        st.markdown("## 💚 RuralCare")
        st.caption("Care, closer to home")
        guest_pages = ["Home", "Find hospitals", "Login / Register", "AI assistant"]
        if "guest_nav" not in st.session_state or st.session_state["guest_nav"] not in guest_pages:
            st.session_state["guest_nav"] = st.session_state.get("page", "Home")
        selected = st.radio("Explore", guest_pages, key="guest_nav")
        st.session_state["page"] = selected
        st.markdown("---")
        st.caption("Fictional demonstration data · No real-time availability")
    page = st.session_state.get("page", "Home")
    if page == "Home":
        render_home()
    elif page == "Find hospitals":
        st.title("Find hospitals")
        render_hospital_search()
    elif page == "Login / Register":
        render_auth()
    elif page == "AI assistant":
        st.title("Your health information companion")
        render_chatbot()


try:
    run_app()
except DataStoreError as exc:
    st.error("A data operation could not be completed: {}".format(exc))
