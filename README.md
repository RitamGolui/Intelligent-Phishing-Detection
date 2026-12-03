# 🛡️ Intelligent Phishing Detection System

### AI-Powered Email & URL Threat Detection

An intelligent cybersecurity project that combines Machine Learning, Natural Language Processing (NLP), and URL security analysis to identify phishing emails and potentially malicious links.

The system analyzes email content, extracts embedded URLs, and combines multiple detection signals to provide a comprehensive phishing risk assessment.

---

## 📌 Overview

Phishing attacks are a major cybersecurity threat. Attackers often use fraudulent emails, fake websites, and social engineering techniques to steal sensitive information.

**Intelligent Phishing Detection** aims to identify these threats through two major components:

- **Email Analysis:** Detects phishing attempts by analyzing email content using NLP and Machine Learning.
- **URL Analysis:** Examines embedded URLs using URL-based features and security indicators.

The project also incorporates Explainable AI to make model predictions easier to understand.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| Email Detection | Classifies emails as Safe or Phishing |
| URL Extraction | Automatically extracts URLs from email content |
| URL Analysis | Examines suspicious URL characteristics |
| ML Classification | Uses TF-IDF and Logistic Regression |
| Explainable AI | Uses SHAP to interpret predictions |
| Risk Assessment | Displays prediction probabilities and security indicators |
| Interactive Dashboard | Built with Streamlit |
| Data Visualization | Uses Plotly for visual analysis |

---

## 🧠 Technologies & Tools

| Technology | Application |
|---|---|
| Python | Core Development |
| Pandas | Data Processing |
| NumPy | Numerical Operations |
| Scikit-learn | Machine Learning |
| NLP | Email Text Processing |
| TF-IDF | Text Feature Extraction |
| Logistic Regression | Email Classification |
| SHAP | Model Explainability |
| Streamlit | Interactive Web Interface |
| Plotly | Data Visualization |
| Joblib | Model Serialization |

---

## ⚙️ System Architecture

```text
                 EMAIL INPUT
                      |
                      v
              TEXT PREPROCESSING
                      |
              +-------+-------+
              |               |
              v               v
         EMAIL TEXT       URL EXTRACTION
              |               |
              v               v
          TF-IDF         URL FEATURE
              |          EXTRACTION
              v               |
       LOGISTIC REGRESSION     v
              |          URL ML MODEL
              |               |
              +-------+-------+
                      |
                      v
               COMBINED ANALYSIS
                      |
                      v
                FINAL RESULT
                      |
                      v
              STREAMLIT DASHBOARD
                      |
                      v
              SHAP EXPLANATION
```

---

## 🔬 Machine Learning Methodology

### 1. Email Phishing Detection

The email classification component follows these steps:

- Email text preprocessing
- HTML tag removal
- URL and email address normalization
- TF-IDF feature extraction
- Logistic Regression model training
- Model evaluation and prediction

**Classification Output:**

- Safe Email
- Phishing Email

### 2. URL Phishing Detection

The URL analysis component extracts multiple security-related features, including:

- URL length and domain structure
- Suspicious keywords
- Domain age
- SSL certificate information
- URL entropy
- Brand impersonation indicators
- Suspicious numeric domains
- Redirect and threat intelligence indicators

These features are analyzed using a trained Machine Learning model and additional security checks.

### 3. Explainable AI (SHAP)

SHAP is integrated to understand the contribution of individual words to email classification predictions.

It helps make the model's decisions more interpretable instead of showing predictions alone.

---

## 📂 Project Structure

```text
Intelligent-Phishing-Detection/
│
├── app.py
│
├── features.py
│
├── model.pkl
│
├── logistic_model.pkl
│
├── tfidf_vectorizer.pkl
│
├── requirements.txt
│
├── hacking_background.mp4
│
└── README.md
```

**Note:** The original training dataset is not included in this repository due to its large file size. The trained model files are included separately so that the application can perform predictions without loading the original training dataset.

---

## 🚀 Installation & Execution

### Step 1: Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/Intelligent-Phishing-Detection.git
```

### Step 2: Navigate to the Project

```bash
cd Intelligent-Phishing-Detection
```

### Step 3: Install Required Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Run the Application

```bash
streamlit run app.py
```

The application will start locally and open in your default web browser.

---

## 📊 Application Capabilities

The application provides:

- Email content analysis
- Automated URL extraction
- Safe and phishing classification
- Email prediction probability
- URL security indicators
- Combined email and URL analysis
- SHAP-based prediction explanations
- Interactive visualizations

---

## 🔮 Future Enhancements

- Multilingual phishing email detection
- Advanced NLP and Deep Learning integration
- Improved detection of zero-day phishing attacks
- Additional threat intelligence integration
- Attachment-based threat analysis
- Continuous model evaluation and improvement

---

## ⚠️ Disclaimer

This project is developed for educational, research, and cybersecurity purposes.

Machine Learning models may produce false positives and false negatives. Predictions should not be considered a guarantee of security. Always verify suspicious emails and URLs using additional security measures.

---

## 👨‍💻 Author

**Ritam Golui**

B.Tech – Computer Science and Engineering (Cyber Security)

---

<div align="center">

**Intelligent Phishing Detection System**

*Machine Learning × NLP × Cybersecurity × Explainable AI*

⭐ If you find this project interesting, consider giving it a star!

</div>
