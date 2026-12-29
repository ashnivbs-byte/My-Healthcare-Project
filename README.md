# RuralCare

RuralCare is a fictional, educational demonstration of a rural healthcare access and referral coordination web app. It uses Streamlit, Python, JSON, pandas and matplotlib. It is not a healthcare provider, emergency service, or live hospital directory. The hospital and patient records included by the app are fictional, and listed service availability is not real-time.

## Requirements

- Windows 10 or 11
- Python 3.10 or later installed from [python.org](https://www.python.org/downloads/windows/)
- Visual Studio Code (optional, for editing)

During Python installation, select **Add python.exe to PATH**. In VS Code, install the Microsoft Python extension and open the RuralCare project folder.

## Run on Windows

Open the VS Code terminal (**Terminal → New Terminal**) in this folder. Create and activate a virtual environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use Command Prompt instead:

```cmd
.venv\Scripts\activate.bat
```

Install the required packages:

```powershell
pip install streamlit pandas matplotlib
```

Start the application:

```powershell
streamlit run app.py
```

Streamlit opens the application in your default web browser. If it does not, visit the **Local URL** shown in the terminal (usually `http://localhost:8501`).

## Demonstration sign-ins

The app creates fictional examples in `data\` the first time it runs. The following demonstration accounts use the same password:

| Role | Mobile | Password |
| --- | --- | --- |
| Patient | `9000000001` | `RuralCare123!` |
| Doctor | `9000000002` | `RuralCare123!` |
| Seva Community Hospital | `9000000003` | `RuralCare123!` |
| Admin | `9000000004` | `RuralCare123!` |
| Asha District Health Centre | `9000000005` | `RuralCare123!` |
| Janani Family Care Centre | `9000000006` | `RuralCare123!` |

Use only fictional information in this demonstration. Patient self-registration creates patient accounts; administrators create doctor and hospital accounts.

## Data and safety notes

- JSON files are stored under `data\`. The app creates missing files and seeds fictional samples on first run when no user accounts exist; it does not restore records that are later deleted.
- Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, never as plain text.
- Patient dashboards show only the signed-in patient's own profile, appointments, notifications and referrals. Aadhaar is masked in views and is not editable after registration.
- Hospital recommendations are suggestions for a doctor to review and confirm. They do not make medical decisions.
- The chat assistant gives basic educational information only. It cannot diagnose or prescribe. For urgent situations, contact local emergency services.
- This is a local demonstration, not production healthcare software. Do not expose it to the public internet or use real patient data. Production deployment requires security, privacy, access-control, backup and clinical governance review.
- Back up the `data\` folder before manually changing JSON files. If a data file contains invalid JSON, the app reports the problem rather than overwriting it.

## Project files

- `app.py` — Streamlit application, validation, role-specific pages, JSON storage and demo records.
- `data\users.json`, `patients.json`, `doctors.json`, `hospitals.json`, `appointments.json`, `referrals.json`, `notifications.json`, `activity.json` — persistent JSON record stores created on first run.
