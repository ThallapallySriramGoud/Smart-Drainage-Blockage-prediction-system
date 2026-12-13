# Smart Drainage Blockage Detection and Material Identification System

This is a college micro project by Team 05 at MLRIT.  
The demo model uses an ESP32, depth sensors at points A, B and C, flow, temperature and infrared (IR) sensors, and an ESP32-CAM.  
`simulate.py` stands in for the hardware and sends sample readings and material detections to the dashboard.

## Features

- **Live dashboard.** The Home tab shows an animation of water flowing through the drain. Readings, Analysis, Charts and Assistant show the sensor values, detection results, trends and chat. A grey “Waiting for sensor data” banner appears before the first reading. A grey “Device offline” banner appears when the last reading is over 30 seconds old.
- **Blockage detection.** The app compares water levels between sensor points. It checks the level difference, the drop in flow and how fast the levels change.
- **Material identification.** The camera's image model supplies a material label and confidence. The labels are `ROCK`, `PLASTIC`, `RUBBER`, `WOOD`, `OTHER` and `UNKNOWN`. The app also accepts `SAND` and `GRAVEL`.
- **Incident tracking.** A `BLOCKAGE` or `CRITICAL` reading opens an incident at the affected location. Five consecutive `NORMAL` readings mark the sensor event as cleared. Operators track the work separately with `DETECTED`, `ACKNOWLEDGED`, `IN_PROGRESS`, `COMPLETED`, `COULD_NOT_CLEAR` and `FALSE_ALARM`. Each incident has notes and an action log.
- **Response and alerts.** The playbook lists steps, tools and safety notes for the material. The AI assistant uses Google Gemini and falls back to local keyword matching when Gemini is unavailable. Telegram alerts report new blockages and devices going offline or coming back online.
- **Admin tools.** Admins can review regions, create a region or operator, and manage device keys and join codes. Statistics shows incident counts and completion times. Map shows device status and lets admins place regions on OpenStreetMap.
- **History and reports.** Filter incident history and export the matching rows as CSV. Open an incident and select **Print report** to print it or save it as a PDF.
- **Phone and profile.** Install the dashboard as a progressive web app (PWA) from a supported phone browser. Private pages need a network connection. Signed-in users can update their details on the profile page.

## Users and roles

Admins and operators use the same login page. An admin manages all regions. An operator belongs to one region and sees its readings and incidents.

To sign up, choose **Sign up** and verify a Gmail account with Google. Then choose a username and password and enter the region join code from the admin. Anyone issued a temporary password must change it at first login. Five wrong login attempts lock that username from the same IP address for five minutes.

## Tech stack

- Flask serves the pages and API. Flask-SQLAlchemy stores the data in SQLite locally and in Neon Postgres online.
- Gunicorn runs Flask on the free Render web service. UptimeRobot calls `/health` to help keep the app awake.
- Chart.js draws the charts. Leaflet displays the map with OpenStreetMap tiles.
- Firebase Authentication verifies Google sign-up. Google Gemini powers the assistant. A Telegram bot sends alerts.

## Project structure

Paths below are relative to `drainage-dashboard/`.

| File or folder | Purpose |
| --- | --- |
| `app.py` | Flask routes, database models, detection rules and alerts |
| `playbook.py` | Recommended work steps, tools and safety notes |
| `simulate.py` | Sensor and camera simulator |
| `requirements.txt` | Python dependencies |
| `test_login.py` | Login, sign-up, access and CSV checks |
| `templates/index.html` | Live dashboard |
| `templates/login.html`, `templates/signup.html`, `templates/signup_complete.html` | Login and Google sign-up |
| `templates/change_password.html`, `templates/profile.html` | Password and profile pages |
| `templates/admin.html`, `templates/admin_stats.html`, `templates/admin_map.html` | Admin overview, statistics and map |
| `templates/incidents.html`, `templates/incident_detail.html`, `templates/incident_report.html` | Incident history, details and printable report |
| `static/icons/` | Phone icons: `icon-192.png`, `icon-512.png`, `icon-maskable-512.png` and `apple-touch-icon.png` |

## Run it on your computer

Open Windows PowerShell in the repository root. Use `py` in place of `python` if Windows cannot find Python.

```powershell
cd .\drainage-dashboard
python -m pip install -r requirements.txt
```

For a new local database, leave `DATABASE_URL` unset. Choose the first admin login when prompted. The app creates this account only when the users table is empty.

```powershell
$admin = Get-Credential -Message 'Choose the first local admin login'
$env:ADMIN_USERNAME = $admin.UserName
$env:ADMIN_PASSWORD = $admin.GetNetworkCredential().Password
python app.py
```

Open [the local dashboard](http://localhost:5000). Sign in as the admin and create a region. Copy its **device key** for the simulator. Select the region to view its dashboard.

Open a second PowerShell window in `drainage-dashboard` and run:

```powershell
$env:SERVER_URL = 'http://localhost:5000'
$env:REGION_KEY = Read-Host 'Paste the region device key'
python simulate.py
```

A default run takes about 22 minutes. The four phases are normal flow, blockage building, blockage holding and blockage clearing. You can pass a duration in minutes, a material, or both. For example, `python simulate.py 10 PLASTIC` runs a ten-minute plastic blockage demo. `DURATION_MIN` sets the default run length. `SIM_INTERVAL` sets the time between readings in seconds. It defaults to five seconds.

## Environment variables

Set deployment values in Render. For Neon, `DATABASE_URL` must be one line starting with `postgresql://`.

| Name | What it does |
| --- | --- |
| `DATABASE_URL` | Connects the app to its database. Local runs use SQLite when this is unset. |
| `SECRET_KEY` | Signs Flask sessions. Keep it private and stable across deployments. |
| `ADMIN_USERNAME` | Sets the username of the first admin on an empty database. |
| `ADMIN_PASSWORD` | Sets the password for that first admin. |
| `GEMINI_API_KEY` | Gives the assistant access to Google Gemini. |
| `GEMINI_MODEL` | Selects the Gemini model for chat. |
| `FIREBASE_API_KEY` | Configures Firebase sign-in in the browser. |
| `FIREBASE_AUTH_DOMAIN` | Sets the Firebase domain used during sign-in. |
| `FIREBASE_PROJECT_ID` | Identifies the Firebase project for sign-in and token checks. |
| `FIREBASE_APP_ID` | Identifies the Firebase web app. |
| `TELEGRAM_BOT_TOKEN` | Lets the bot send alerts. |
| `TELEGRAM_CHAT_ID` | Selects the chat that receives alerts. |
| `REGION_KEY` | Gives the simulator the device key for its region. |
| `SERVER_URL` | Tells the simulator which dashboard to send readings to. |
| `SIM_INTERVAL` | Sets the number of seconds between simulated readings. |
| `DURATION_MIN` | Sets the default simulation length in minutes. |

## Deployment

1. Create a Neon Postgres database. Set its connection string as `DATABASE_URL` in the Render web service.
2. Connect the GitHub repository to a free Render web service. Set the root directory to `drainage-dashboard`, the build command to `pip install -r requirements.txt` and the start command to `gunicorn app:app`.
3. Set `SECRET_KEY` and the first admin credentials before the first deploy. Add the settings for the integrations you use. Enable auto-deploy so pushing to the connected GitHub branch deploys the app.
4. Enable Google sign-in in Firebase Authentication. Add the service's full `onrender.com` hostname to Firebase's authorized domains.
5. Set up an UptimeRobot HTTP monitor for the deployed site's `/health` route every five minutes. This checks the database and triggers the offline device check.

## Device API

Send JSON with `Content-Type: application/json`. For both requests, set the `X-API-Key` header to the region's device key. Each region has its own key. The server uses it to assign incoming data to the right region.

**`POST /api/data`** sends one sensor reading. Depth is in centimetres, flow is in litres per minute and temperature is in degrees Celsius.

```json
{"depth_a": 4.2, "depth_b": 6.8, "depth_c": 2.1, "flow": 1.7, "temp": 27.5}
```

**`POST /api/material`** sends one material detection. Confidence ranges from 0 to 1. The IR field records whether the infrared sensor detected an object.

```json
{"material": "PLASTIC", "confidence": 0.87, "ir_detected": true}
```

### Main pages and routes

| Route | Purpose |
| --- | --- |
| `/login`, `/signup`, `/signup/complete` | Sign in or create an operator account |
| `POST /auth/firebase` | Verify Google sign-in before completing sign-up |
| `/`, `/profile`, `/change-password` | Dashboard and account pages |
| `/admin`, `/admin/stats`, `/admin/map` | Region overview, statistics and map |
| `/incidents`, `/incidents/<id>` | Filter history and open an incident |
| `/incidents/export.csv`, `/incidents/<id>/report` | Export filtered history or print one incident |
| `/api/latest`, `/api/history`, `/api/alerts` | Latest reading, recent readings and alerts |
| `POST /api/chat` | Ask the regional assistant a question |
| `/manifest.webmanifest`, `/sw.js` | Phone installation and offline message |
| `/health` | Service and database health check |

## Honest notes and limits

- Blockage detection uses fixed thresholds for level differences, flow and trends. It has no trained machine learning model for blockage prediction. Material identification uses an image model. In a simulator run, the script supplies the label directly.
- The estimated hardware cost is about ₹2,745. The claim of a warning “12 to 24 hours early” has not been tested.
- The free Render service can sleep after about 15 minutes without traffic and blocks outbound email ports. Free Neon and Gemini plans have usage limits.
- Telegram alerts from all regions go to one configured chat.

## Tests

From `drainage-dashboard`, run `python test_login.py`. It uses a temporary SQLite database for login, sign-up, access control, health and CSV export checks.
