# 🛡️ PHISHNET AI
### Intelligent Phishing Defense & Threat Detection Application

**Detect Smarter. Stay Safer. Defend Digitally.**

PHISHNET AI is an AI-powered cybersecurity application designed to help users identify phishing emails, suspicious URLs, fraudulent messages, and potentially fake websites.

Using Machine Learning, Natural Language Processing (NLP), and Explainable AI, the application analyzes digital threats, identifies suspicious patterns, generates risk assessments, and provides intelligent security recommendations.

---

## 🚀 About the Application

Online scams, phishing attacks, and fraudulent websites are becoming increasingly common. Many users struggle to distinguish legitimate digital communication from malicious attempts.

PHISHNET AI aims to make cybersecurity more accessible by providing an intelligent platform where users can analyze suspicious digital content and receive understandable security assessments.

The application combines multiple threat detection modules into one user-friendly platform.

## ✨ Key Features

### 📧 1. Email Phishing Detection
- Analyze suspicious email content.
- Identify phishing-related language patterns.
- Detect suspicious links within emails.
- Classify emails into risk categories.
- Generate explainable detection results.

### 🔗 2. Intelligent URL Analysis
- Analyze suspicious website URLs.
- Examine domain and subdomain characteristics.
- Identify unusual URL patterns.
- Evaluate HTTPS indicators.
- Generate URL risk assessments.

### 🌐 3. Fake Website Detection
- Assess website legitimacy indicators.
- Examine available domain information.
- Analyze website security metadata.
- Identify potentially suspicious websites.

### 💬 4. Fraudulent Message Detection
- Analyze SMS and digital messages.
- Identify suspicious offers and payment requests.
- Detect possible impersonation attempts.
- Classify potentially fraudulent messages.

### 🧠 5. Explainable AI Engine
- Machine Learning-based threat classification.
- Intelligent risk scoring.
- Explainable prediction results.
- Suspicious feature identification.
- AI-generated security recommendations.

### 🎓 6. Security Awareness Center
- Interactive cybersecurity lessons.
- Phishing awareness quizzes.
- Educational security scenarios.
- Online safety tips.

### 📊 7. Security Dashboard
- Threat detection statistics.
- Analysis history.
- Risk distribution visualization.
- Security reports.
- Detection performance analytics.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| React.js | Frontend |
| JavaScript | Application functionality |
| Tailwind CSS | User interface styling |
| Python | Backend and AI development |
| FastAPI | REST API |
| Scikit-learn | Machine Learning |
| NLP | Text analysis |
| Pandas | Dataset processing |
| NumPy | Numerical operations |
| SQLite | Database |
| Recharts | Data visualization |

---

## 🧠 Artificial Intelligence & Machine Learning

PHISHNET AI integrates machine learning and NLP techniques to analyze suspicious digital content.

Planned algorithms and techniques:

- Logistic Regression
- Random Forest
- TF-IDF Vectorization
- Natural Language Processing
- URL Feature Extraction
- Explainable AI

### Model Evaluation

The machine learning models will be evaluated using:

- Accuracy
- Precision
- Recall
- F1-Score
- Confusion Matrix

Actual performance metrics will be added after model training and testing.

---

## 🏗️ Application Architecture

```text
             USER
               |
               v
        REACT APPLICATION
               |
               v
         FASTAPI BACKEND
               |
       +-------+--------+
       |       |        |
       v       v        v
     EMAIL    URL     MESSAGE
    ANALYSIS ANALYSIS ANALYSIS
       |       |        |
       +-------+--------+
               |
               v
       EXPLAINABLE AI
               |
               v
        THREAT ANALYSIS
               |
               v
      SECURITY RECOMMENDATIONS
               |
               v
       DASHBOARD & REPORTS
               |
               v
          SQLITE DATABASE
```

---

## 📂 Project Structure

```text
PHISHNET-AI/
│
├── frontend/
│   ├── public/
│   └── src/
│       ├── components/
│       ├── pages/
│       ├── assets/
│       ├── services/
│       └── App.jsx
│
├── backend/
│   ├── app/
│   │   ├── routes/
│   │   ├── models/
│   │   ├── services/
│   │   ├── utils/
│   │   └── main.py
│   │
│   ├── datasets/
│   ├── ml_models/
│   ├── database/
│   └── requirements.txt
│
├── docs/
├── README.md
└── .gitignore
```

---

## ⚙️ Installation & Setup

### Prerequisites

Make sure you have installed:

- Python 3.11+
- Node.js and npm
- Visual Studio Code
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/PHISHNET-AI.git

cd PHISHNET-AI
```

### 2. Backend Setup

```bash
cd backend

python -m venv venv
```

Activate the virtual environment on Windows:

```bash
venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the backend:

```bash
uvicorn app.main:app --reload
```

Backend URL:

```text
http://127.0.0.1:8000
```

API Documentation:

```text
http://127.0.0.1:8000/docs
```

### 3. Frontend Setup

Open another terminal:

```bash
cd frontend

npm install

npm run dev
```

Open the local development URL displayed in your terminal.

---

## 🔐 Security & Privacy

PHISHNET AI is designed for defensive cybersecurity and educational purposes.

- Does not require users to provide passwords for threat analysis.
- Does not automatically execute suspicious content.
- Does not automatically open potentially malicious URLs.
- Uses public or appropriately licensed datasets.
- Prioritizes user privacy.
- Provides risk assessments rather than claiming absolute certainty.

**Important:** AI-generated predictions are security assessments, not definitive proof that a website, email, or message is malicious.

---

## 🎯 Project Objectives

1. Develop an intelligent phishing detection application.
2. Apply Machine Learning to real-world cybersecurity challenges.
3. Analyze suspicious emails, URLs, and messages.
4. Implement Explainable AI for understandable predictions.
5. Provide intelligent security recommendations.
6. Promote cybersecurity awareness among users.

---

## 🚀 Future Enhancements

- Real-time browser protection extension.
- Multilingual phishing detection.
- Advanced threat intelligence integration.
- Improved fake website detection.
- Enhanced AI-based threat classification.
- Organization-level security monitoring.

---

## 👩‍💻 Developer

**Eman Fatima**

Information Security | Artificial Intelligence | Machine Learning | Cybersecurity

Developed as an individual university Final Year Project.

---

## 📌 Application Status

**Status: Under Development 🚧**

PHISHNET AI is currently under active development. Features and AI capabilities will be implemented and improved incrementally.

---

## ⭐ Vision

Making digital security smarter, simpler, and more accessible through Artificial Intelligence.

**PHISHNET AI — Detect Smarter. Stay Safer. Defend Digitally.**
