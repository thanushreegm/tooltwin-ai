# ToolTwin AI

**Runtime Behavioral Monitoring and Anomaly Detection for AI-Agent Tools**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-backend-000000?logo=flask&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Isolation%20Forest-F7931E?logo=scikit-learn&logoColor=white)
![Status](https://img.shields.io/badge/status-academic%20prototype-blue)

ToolTwin AI is a security operations dashboard that watches how AI-agent tools behave (file reads, database queries, API calls, outbound email) and flags activity that looks risky. Every event is scored by an **Isolation Forest** model combined with a **contextual rules engine**, and given a risk level of **Low**, **Medium** or **High**. Medium-risk events wait for a human decision; high-risk events are blocked (simulated).

## 🚀 Live Demo

**Try ToolTwin AI:** [Open Live Dashboard](https://tooltwin-ai-q64v.onrender.com)

> **Note:** This is an academic prototype using simulated activity and responses.

> **Team NeuralShield** · CSE (AI & ML) · VTU, 5th semester · Academic prototype

---

## Why this project

AI agents call tools on a user's behalf. A compromised or misbehaving agent can read too many files, change permissions, or move large amounts of data, and normal logs do not make that easy to spot. ToolTwin AI models the *normal* behaviour of each tool and raises an alert when runtime behaviour drifts away from it, with a short explanation of why.

## Features

- **Dashboard Overview**: total, normal, medium and high-risk counts with trend lines, a risk-distribution donut, a tool-behaviour chart, recent events and key insights.
- **Threat Monitoring**: a live feed of medium and high-risk events with the evidence behind each one.
- **Human approval**: medium-risk events can be approved or rejected. High-risk events are blocked (simulated) and can never be approved.
- **Activity Explorer**: search, filter by risk level or tool, click a row for full details, and export to CSV.
- **Custom File Inspector**: upload a TXT, CSV, PDF or DOCX file (up to 5 MB) and scan it for sensitive data.
- **Model Evaluation**: confusion matrix, precision, recall, F1 and ROC-AUC on a labelled simulated test set.
- **Alerts**: toast notifications, warning banners and optional sound alerts for each risk level.
- **Scales to any screen**: the layout keeps the same design on laptops and large monitors.

## How it works

### 1. Behaviour detection (Isolation Forest + rules)

Each simulated tool event has four features: `tool_calls`, `file_access`, `perm_changes` and `data_mb`.

- An **Isolation Forest** (150 trees, trained on 600 simulated samples: 540 normal, 60 attack-like) flags statistical outliers.
- A **rules engine** checks each feature against thresholds and explains the result in plain language.

| Feature | Mild (suspicious) | Severe |
|---|---|---|
| Data transfer | 1,000 MB or more | 6,000 MB or more |
| Permission changes | 2 or more | 5 or more |
| File accesses | 10 or more | 25 or more |
| Tool calls | 40 or more | 80 or more |

| Risk level | Rule |
|---|---|
| **High** | 2 or more severe signals, or an Isolation Forest outlier with at least 1 severe signal |
| **Medium** | An outlier, or 1 severe signal, or 2 or more mild signals |
| **Low** | Everything else |

| Risk | Action |
|---|---|
| Low | Allow |
| Medium | Warn and request human approval |
| High | Simulated block (cannot be approved) |

### 2. File inspection (regex + checksum)

The File Inspector is a **separate detector**. The Isolation Forest only analyses tool *behaviour*; it does not look at file content. File scanning uses pattern rules for secrets and private keys, API keys, passwords, payment-card-like numbers (Luhn-checked), Aadhaar-like numbers, email addresses, phone numbers and "confidential" markers. Results show *what* was found and *on which lines*, never the actual values. Uploaded files are processed in memory and are never saved, changed or deleted.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask |
| ML | scikit-learn (Isolation Forest), NumPy, pandas |
| File parsing | pypdf, python-docx |
| Frontend | HTML, CSS and JavaScript (single file, no framework) |
| Production server | gunicorn |

## Project structure

```text
.
├── server.py          # Flask backend: ML model, rules engine, file inspector, REST API
├── index.html         # Dashboard frontend (served by Flask at "/")
├── requirements.txt   # Python dependencies
├── Procfile           # Start command for hosting platforms
└── README.md
```

## Getting started

**Requirements:** Python 3.10 or newer.

```bash
# 1. Clone the repository
git clone https://github.com/thanushreegm/tooltwin-ai.git
cd tooltwin-ai

# 2. (Optional) create a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the server
python server.py
```

Open **http://127.0.0.1:5050** in your browser and click **Generate Activity**.

> `gunicorn` in `requirements.txt` is only for Linux hosting. It does not run on Windows, and you do not need it locally.

## API reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | The dashboard |
| GET | `/status` | Health check |
| GET | `/api/summary` | Counts, chart data, trends and insights |
| GET | `/api/events` | Events. Optional: `q`, `risk`, `tool`, `limit` |
| GET | `/api/threats` | Medium and high-risk events |
| POST | `/api/simulate` | Generate activity. Body: `{"count": 1}` (1 to 20) |
| POST | `/api/events/<id>/decision` | Approve or reject a medium event. Body: `{"decision": "approve"}` or `"reject"` |
| POST | `/api/inspect` | Scan an uploaded file (multipart field `file`) |
| GET | `/api/evaluation` | Model evaluation metrics |
| GET | `/api/export.csv` | Export events as CSV |
| POST | `/api/reset` | Clear all activity |

## Model evaluation

Measured on **300 freshly simulated, labelled activities** (150 normal, 75 medium-type, 75 attack-type) with a fixed random seed:

| Metric | Result |
|---|---|
| Overall accuracy | 96.7% |
| Precision (suspicious) | 100% |
| Recall (suspicious) | 100% |
| ROC-AUC (Isolation Forest scores alone, attack-type vs the rest) | 0.994 |

> **Important:** The labels come from the simulator's own scenarios, so these numbers show how well the pipeline recovers *known* scenarios. They are **not** accuracy on real-world AI-agent traffic.

## Deployment

The project is ready for a Python web host such as [Render](https://render.com):

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `gunicorn server:app --workers 1 --threads 4 --timeout 120`

Keep a **single worker**: events are stored in memory, so extra workers would each hold a separate list.

## Limitations

- All activity is **simulated**, and blocking is **simulated**. No operating-system or network protection is applied.
- Events live in memory and are cleared when the server restarts. Anyone using the app shares the same data.
- There is no login. Do not expose a public deployment with real files.
- The file inspector uses pattern matching, so it can miss unusual formats or produce false positives. Scanned (image-only) PDFs are not supported.
- The model is trained on synthetic data and has not been tested on real tool logs.

## Future work

- Train and test on real tool-call logs from AI-agent frameworks
- Persistent storage (database) and per-user history
- Authentication and role-based approvals
- Per-tool behaviour profiles and drift detection
- Real enforcement hooks instead of simulated blocking

## Team

**Team NeuralShield** · CSE (AI & ML), VTU, 5th semester

*Smarter Security. Safer AI.*

## License

No license has been chosen yet. Add a `LICENSE` file (for example MIT) if you want others to reuse the code.
