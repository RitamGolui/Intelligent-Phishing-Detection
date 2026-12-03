
import re
import base64
import nltk
import joblib
import pickle
import shap
import streamlit as st
import pandas as pd
import plotly.express as px

from urllib.parse import urlparse
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize

# ============================================================
# URL MODEL FUNCTIONS
# ============================================================

from features import (
    extract_features,
    normalize_url,
    is_valid_url,
    analyze_reasons,
    virustotal_score,
    get_domain_age,
    has_valid_ssl,
    gibberish_score,
    suspicious_numeric_domain,
    brand_impersonation
)


# ============================================================
# PAGE CONFIG
# ============================================================

st.set_page_config(
    page_title="Phishing Email Detection AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)


# ============================================================
# NLTK SETUP
# ============================================================

@st.cache_resource
def load_nltk_resources():

    resources = [
        ("tokenizers/punkt", "punkt"),
        ("tokenizers/punkt_tab", "punkt_tab"),
        ("corpora/stopwords", "stopwords")
    ]

    for path, package in resources:

        try:
            nltk.data.find(path)

        except LookupError:
            nltk.download(package, quiet=True)


load_nltk_resources()

stop_words = set(stopwords.words("english"))


# ============================================================
# LOAD MODELS
# ============================================================

@st.cache_resource
def load_models():

    tfidf_vectorizer = joblib.load(
        "tfidf_vectorizer.pkl"
    )

    logistic_model = joblib.load(
        "logistic_model.pkl"
    )

    with open("model.pkl", "rb") as f:
        url_model = pickle.load(f)

    return (
        tfidf_vectorizer,
        logistic_model,
        url_model
    )


try:

    (
        tfidf_vectorizer,
        logistic_model,
        url_model
    ) = load_models()

except Exception as e:

    st.error(
        "❌ Model files could not be loaded."
    )

    st.code(
        """
Make sure these files are present inside
the same folder as app.py:

1. tfidf_vectorizer.pkl
2. logistic_model.pkl
3. model.pkl
4. features.py
5. hacking_background.mp4
        """
    )

    st.exception(e)

    st.stop()


# ============================================================
# TEXT CLEANING
# ============================================================

def clean_text(text):

    text = str(text)

    text = text.lower()

    text = re.sub(
        r"<.*?>",
        " ",
        text
    )

    text = re.sub(
        r"[^\w\s]",
        " ",
        text
    )

    text = re.sub(
        r"\s+",
        " ",
        text
    ).strip()

    new_text = ""

    for char in text:

        if char.isascii():
            new_text += char

    text = new_text

    words = word_tokenize(text)

    cleaned_words = []

    for word in words:

        if word not in stop_words:
            cleaned_words.append(word)

    return " ".join(cleaned_words)


# ============================================================
# EXTRACT URLS FROM EMAIL
# ============================================================

def extract_urls_from_email(text):

    url_pattern = r'(?i)\b(?:(?:https?|ftp)://|www\.)[^\s<>"\'\]\)]+'

    urls = re.findall(
        url_pattern,
        text
    )

    cleaned_urls = []

    for url in urls:

        url = url.rstrip(
            ".,;:!?)]}>\"'"
        )

        if url not in cleaned_urls:
            cleaned_urls.append(url)

    return cleaned_urls


# ============================================================
# NORMALIZE EMAIL URL
# ============================================================

def prepare_url(url):

    url = url.strip()

    if url.startswith("www."):
        url = "https://" + url

    elif not url.startswith(
        ("http://", "https://")
    ):
        url = "https://" + url

    return url


# ============================================================
# URL MODEL ANALYSIS
# ============================================================

def analyze_url_with_model(url):

    original_url = url

    try:

        url = prepare_url(url)

        # ----------------------------------------------------
        # URL VALIDATION
        # ----------------------------------------------------

        if not is_valid_url(url):

            return {
                "url": original_url,
                "status": "invalid",
                "safe_probability": 0,
                "phishing_probability": 100,
                "confidence": 100,
                "domain": "Invalid URL",
                "ssl": False,
                "domain_age": 0,
                "virustotal": 0,
                "reasons": ["Invalid or malformed URL"]
            }

        # ----------------------------------------------------
        # EXTRACT URL FEATURES
        # ----------------------------------------------------

        features = extract_features(
            url,
            online=True
        )

        # ----------------------------------------------------
        # MODEL PREDICTION
        # ----------------------------------------------------

        url_prediction = url_model.predict(
            [features]
        )[0]

        url_probabilities = url_model.predict_proba(
            [features]
        )[0]

        safe_probability = float(
            url_probabilities[0] * 100
        )

        phishing_probability = float(
            url_probabilities[1] * 100
        )

        # ----------------------------------------------------
        # EXTRA SECURITY CHECKS
        # ----------------------------------------------------

        domain = urlparse(url).netloc

        ssl_status = has_valid_ssl(url)

        domain_age = get_domain_age(
            domain
        )

        vt_score = virustotal_score(
            url
        )

        gibberish = gibberish_score(
            domain
        )

        numeric_domain = suspicious_numeric_domain(
            domain
        )

        brand_impersonation_result = brand_impersonation(
            url
        )

        reasons = []

        try:

            reasons = analyze_reasons(
                url,
                features
            )

        except Exception:

            reasons = []

        # ----------------------------------------------------
        # FINAL URL STATUS
        # ----------------------------------------------------

        forced_phishing = False

        if brand_impersonation_result:
            forced_phishing = True

        if gibberish > 0.7:
            forced_phishing = True

        if numeric_domain:
            forced_phishing = True

        if not ssl_status:
            forced_phishing = True

        if vt_score > 0:
            forced_phishing = True

        # ----------------------------------------------------
        # STATUS LOGIC
        # ----------------------------------------------------

        if forced_phishing:

            status = "phishing"

            confidence = max(
                phishing_probability,
                75
            )

        elif phishing_probability >= 75:

            status = "phishing"

            confidence = phishing_probability

        elif phishing_probability >= 40:

            status = "suspicious"

            confidence = phishing_probability

        else:

            status = "safe"

            confidence = safe_probability

        return {

            "url": original_url,

            "status": status,

            "safe_probability": safe_probability,

            "phishing_probability": phishing_probability,

            "confidence": confidence,

            "domain": domain,

            "ssl": ssl_status,

            "domain_age": domain_age,

            "virustotal": vt_score,

            "gibberish": gibberish,

            "numeric_domain": numeric_domain,

            "brand_impersonation": brand_impersonation_result,

            "reasons": reasons

        }

    except Exception as e:

        return {

            "url": original_url,

            "status": "error",

            "safe_probability": 0,

            "phishing_probability": 0,

            "confidence": 0,

            "domain": "Could not analyze",

            "ssl": False,

            "domain_age": 0,

            "virustotal": 0,

            "reasons": [
                str(e)
            ]

        }


# ============================================================
# BACKGROUND VIDEO
# ============================================================

def add_video_background(video_file):

    try:

        with open(
            video_file,
            "rb"
        ) as video:

            video_bytes = video.read()

        video_base64 = base64.b64encode(
            video_bytes
        ).decode()

        video_html = f"""
        <video autoplay muted loop playsinline id="bg-video">
            <source src="data:video/mp4;base64,{video_base64}" type="video/mp4">
            Your browser does not support the video tag.
        </video>
        """

        st.markdown(
            video_html,
            unsafe_allow_html=True
        )

    except FileNotFoundError:

        st.error(
            f"⚠️ '{video_file}' !"
        )


add_video_background(
    "hacking_background.mp4"
)


# ============================================================
# CUSTOM CSS
# ============================================================

st.markdown(
    """
<style>

@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;900&family=Inter:wght@400;500;600;700&display=swap');

.stApp {
    background: transparent !important;
    color: #e2e8f0;
    font-family: 'Inter', sans-serif;
}

#bg-video {
    position: fixed;
    top: 0;
    left: 0;
    width: 100vw;
    height: 100vh;
    z-index: -10;
    object-fit: cover;
    filter: brightness(0.95) contrast(1.10) saturate(1.1);
}

.stApp::before {
    content: "";
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(3, 1, 5, 0.15);
    z-index: -9;
    pointer-events: none;
}

.block-container {
    padding-top: 3rem;
    padding-bottom: 3rem;
    max-width: 1100px;
}

.hero {
    text-align: center;
    padding: 20px 10px;
    margin-bottom: 35px;
    background: transparent !important;
    border: none !important;
    box-shadow: none !important;
}

.hero-icon {
    font-size: 52px;
    margin-bottom: 10px;
    filter: drop-shadow(0 0 15px rgba(255, 0, 60, 0.9));
}

.hero-title {
    font-family: 'Orbitron', sans-serif;
    font-size: 40px;
    font-weight: 900;
    letter-spacing: 1px;
    background: linear-gradient(90deg, #ffffff, #ff3366, #ff9900);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin-bottom: 10px;
    text-shadow: 0 4px 15px rgba(0,0,0,0.5);
}

.hero-subtitle {
    color: #e2e8f0;
    font-size: 15px;
    font-weight: 500;
    text-shadow: 0 2px 6px rgba(0,0,0,0.9);
}

.input-label-custom {
    font-size: 18px;
    font-weight: 700;
    color: #ffffff;
    margin-bottom: 4px;
    text-shadow: 0 2px 5px rgba(0,0,0,0.9);
}

.input-desc-custom {
    color: #cbd5e1;
    font-size: 13px;
    margin-bottom: 12px;
    text-shadow: 0 1px 4px rgba(0,0,0,0.9);
}

div[data-baseweb="base-input"],
.stTextArea div,
.stTextArea textarea {
    background: rgba(0, 0, 0, 0.25) !important;
    color: #ffffff !important;
    border-color: rgba(255, 51, 102, 0.5) !important;
}

.stTextArea textarea {
    border-radius: 14px !important;
    font-size: 15px !important;
    padding: 16px !important;
    backdrop-filter: blur(4px);
    -webkit-backdrop-filter: blur(4px);
    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
}

.stTextArea textarea:focus {
    border-color: #ff3366 !important;
    box-shadow: 0 0 20px rgba(255, 51, 102, 0.6),
                0 4px 20px rgba(0, 0, 0, 0.4) !important;
}

.stTextArea label {
    display: none;
}

.stButton > button {
    width: 100%;
    height: 50px;
    border-radius: 14px;
    border: 1px solid rgba(255, 51, 102, 0.7);
    background: linear-gradient(90deg, #cc0033, #ff3366);
    color: white;
    font-size: 16px;
    font-weight: 700;
    letter-spacing: 0.5px;
    transition: all 0.3s ease;
    box-shadow: 0 4px 20px rgba(255, 0, 60, 0.5);
}

.stButton > button:hover {
    transform: translateY(-2px);
    border-color: #ffffff;
    box-shadow: 0 6px 30px rgba(255, 51, 102, 0.9);
}

.result-safe {
    padding: 22px;
    border-radius: 16px;
    background: rgba(0, 40, 20, 0.25);
    border: 1px solid rgba(0, 255, 150, 0.4);
    backdrop-filter: blur(4px);
    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
}

.result-phishing {
    padding: 22px;
    border-radius: 16px;
    background: rgba(50, 5, 12, 0.30);
    border: 1px solid rgba(255, 50, 80, 0.4);
    backdrop-filter: blur(4px);
    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
}

.result-warning {
    padding: 22px;
    border-radius: 16px;
    background: rgba(80, 50, 0, 0.30);
    border: 1px solid rgba(255, 180, 0, 0.5);
    backdrop-filter: blur(4px);
    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
}

.result-title {
    font-size: 24px;
    font-weight: 800;
    margin-bottom: 6px;
}

.info-card {
    padding: 18px;
    border-radius: 14px;
    background: rgba(5, 2, 8, 0.25);
    border: 1px solid rgba(255, 255, 255, 0.08);
    backdrop-filter: blur(4px);
    box-shadow: 0 4px 15px rgba(0,0,0,0.3);
}

.info-title {
    color: #94a3b8;
    font-size: 12px;
    margin-bottom: 4px;
}

.info-value {
    color: #ffffff;
    font-size: 17px;
    font-weight: 700;
}

.url-card {
    padding: 18px;
    border-radius: 14px;
    background: rgba(5, 2, 8, 0.28);
    border: 1px solid rgba(255, 255, 255, 0.10);
    backdrop-filter: blur(4px);
    margin-bottom: 15px;
    box-shadow: 0 4px 15px rgba(0,0,0,0.3);
}

.url-phishing {
    border: 1px solid rgba(255, 50, 80, 0.55);
    background: rgba(50, 5, 12, 0.30);
}

.url-safe {
    border: 1px solid rgba(0, 255, 150, 0.45);
    background: rgba(0, 40, 20, 0.25);
}

.url-warning {
    border: 1px solid rgba(255, 180, 0, 0.55);
    background: rgba(80, 50, 0, 0.25);
}

.shap-card {
    padding: 20px;
    border-radius: 16px;
    background: rgba(5, 2, 8, 0.25);
    border: 1px solid rgba(255, 255, 255, 0.08);
    backdrop-filter: blur(4px);
    margin-top: 20px;
    box-shadow: 0 4px 15px rgba(0,0,0,0.3);
}

.footer {
    text-align: center;
    color: #cbd5e1;
    font-size: 13px;
    margin-top: 45px;
    padding-top: 20px;
    border-top: 1px solid rgba(255, 255, 255, 0.08);
    text-shadow: 0 2px 5px rgba(0,0,0,0.9);
}

.footer-name {
    color: #ff3366;
    font-weight: 700;
}

</style>
""",
    unsafe_allow_html=True
)


# ============================================================
# HERO
# ============================================================

st.markdown('<div class="hero"><div class="hero-icon">🛡️</div><div class="hero-title">Phishing Email Detection AI</div><div class="hero-subtitle">Intelligent & Explainable AI for Phishing Email Detection</div></div>', unsafe_allow_html=True)


# ============================================================
# EMAIL INPUT
# ============================================================

st.markdown('<div style="margin-bottom: 8px;"><div class="input-label-custom">📧 Analyze an Email</div><div class="input-desc-custom">Paste the complete email content below and let the AI analyze whether it is safe or potentially phishing.</div></div>', unsafe_allow_html=True)


email_text = st.text_area(
    "Email Content",
    height=240,
    placeholder="""Example:

Dear Customer,

Your account requires immediate verification.

Click the link below to verify your account:
http://example.com/verify""",
    label_visibility="collapsed"
)


analyze = st.button(
    "🔍 Analyze Email",
    use_container_width=True
)


# ============================================================
# ANALYSIS
# ============================================================

if analyze:

    if not email_text.strip():

        st.warning(
            "⚠️ Please paste an email before analyzing."
        )

        st.stop()


    # ========================================================
    # EMAIL MODEL
    # ========================================================

    cleaned_email = clean_text(
        email_text
    )

    email_tfidf = tfidf_vectorizer.transform(
        [cleaned_email]
    )

    prediction = logistic_model.predict(
        email_tfidf
    )[0]

    probabilities = logistic_model.predict_proba(
        email_tfidf
    )[0]

    safe_probability = probabilities[0] * 100

    phishing_probability = probabilities[1] * 100

    email_model_phishing = (
        prediction == 1
    )


    # ========================================================
    # URL EXTRACTION
    # ========================================================

    extracted_urls = extract_urls_from_email(
        email_text
    )


    # ========================================================
    # URL ANALYSIS
    # ========================================================

    url_results = []

    if extracted_urls:

        with st.spinner(
            "🔗 Analyzing embedded links..."
        ):

            for url in extracted_urls:

                result = analyze_url_with_model(
                    url
                )

                url_results.append(
                    result
                )


    # ========================================================
    # FINAL DECISION
    # ========================================================

    url_model_phishing = any(
        result.get("status") == "phishing"
        for result in url_results
    )

    final_phishing = (
        email_model_phishing
        or
        url_model_phishing
    )


    # ========================================================
    # FINAL RESULT
    # ========================================================

    st.markdown(
        "<br>",
        unsafe_allow_html=True
    )


    if final_phishing:

        st.markdown(f'<div class="result-phishing"><div class="result-title">🚨 Phishing Email Detected</div><div class="result-subtitle">The combined AI security system considers this email suspicious and potentially dangerous.</div><br><b>Email Model Phishing Probability:</b> {phishing_probability:.2f}%<br><br><b>Links Detected:</b> {len(extracted_urls)}</div>', unsafe_allow_html=True)

    else:

        st.markdown(f'<div class="result-safe"><div class="result-title">✅ Safe Email</div><div class="result-subtitle">The combined AI security system considers this email likely to be legitimate.</div><br><b>Email Model Safe Probability:</b> {safe_probability:.2f}%<br><br><b>Links Detected:</b> {len(extracted_urls)}</div>', unsafe_allow_html=True)


    # ========================================================
    # URL SECURITY ANALYSIS
    # ========================================================

    if extracted_urls:

        st.markdown(
            "<br>",
            unsafe_allow_html=True
        )

        st.subheader(
            "🔗 Embedded URL Security Analysis"
        )

        st.caption(
            "Each link is independently analyzed using the URL phishing detection model."
        )


        for i, result in enumerate(
            url_results,
            start=1
        ):

            status = result["status"]

            if status == "phishing":

                card_class = "url-phishing"

                status_text = "🚨 PHISHING URL"

            elif status == "suspicious":

                card_class = "url-warning"

                status_text = "⚠️ SUSPICIOUS URL"

            elif status == "safe":

                card_class = "url-safe"

                status_text = "✅ SAFE URL"

            else:

                card_class = "url-card"

                status_text = "❓ URL ANALYSIS ERROR"


            st.markdown(f'<div class="url-card {card_class}"><div class="result-title">Link {i}: {status_text}</div><div style="word-break: break-all;"><b>URL:</b> {result["url"]}</div><br><b>Phishing Probability:</b> {result["phishing_probability"]:.2f}% &nbsp;&nbsp; | &nbsp;&nbsp; <b>Safe Probability:</b> {result["safe_probability"]:.2f}%</div>', unsafe_allow_html=True)


            # ----------------------------------------------
            # URL INFORMATION CARDS
            # ----------------------------------------------

            col1, col2, col3, col4 = st.columns(4)


            with col1:

                st.markdown(f'<div class="info-card"><div class="info-title">Domain</div><div class="info-value">{result["domain"]}</div></div>', unsafe_allow_html=True)


            with col2:

                ssl_text = (
                    "Valid"
                    if result["ssl"]
                    else "Invalid"
                )

                st.markdown(f'<div class="info-card"><div class="info-title">SSL Certificate</div><div class="info-value">{ssl_text}</div></div>', unsafe_allow_html=True)


            with col3:

                age = result["domain_age"]

                st.markdown(f'<div class="info-card"><div class="info-title">Domain Age</div><div class="info-value">{age} days</div></div>', unsafe_allow_html=True)


            with col4:

                vt = result["virustotal"]

                st.markdown(f'<div class="info-card"><div class="info-title">VirusTotal</div><div class="info-value">{vt}</div></div>', unsafe_allow_html=True)


            # ----------------------------------------------
            # URL RISK FACTORS
            # ----------------------------------------------

            reasons = result.get(
                "reasons",
                []
            )


            if reasons:

                st.markdown(
                    "**🔎 Risk Factors:**"
                )

                for reason in reasons:

                    st.write(
                        f"• {reason}"
                    )


            # ----------------------------------------------
            # EXTRA SECURITY FLAGS
            # ----------------------------------------------

            extra_flags = []


            if result.get(
                "brand_impersonation",
                False
            ):

                extra_flags.append(
                    "Brand impersonation detected"
                )


            if result.get(
                "numeric_domain",
                False
            ):

                extra_flags.append(
                    "Suspicious numeric-heavy domain"
                )


            if result.get(
                "gibberish",
                0
            ) > 0.7:

                extra_flags.append(
                    "Possible gibberish/random domain"
                )


            if not result.get(
                "ssl",
                False
            ):

                extra_flags.append(
                    "SSL certificate validation failed"
                )


            if result.get(
                "virustotal",
                0
            ) > 0:

                extra_flags.append(
                    "VirusTotal reported malicious activity"
                )


            if extra_flags:

                st.markdown(
                    "**🛡️ Security Flags:**"
                )

                for flag in extra_flags:

                    st.write(
                        f"⚠️ {flag}"
                    )


    else:

        st.info(
            "🔗 No HTTP/HTTPS links were detected inside this email."
        )


    # ========================================================
    # COMBINED MODEL EXPLANATION
    # ========================================================

    st.markdown(
        "<br>",
        unsafe_allow_html=True
    )

    st.subheader(
        "🧠 Security Decision Summary"
    )


    col1, col2, col3 = st.columns(3)


    with col1:

        email_status = (
            "🚨 Phishing"
            if email_model_phishing
            else "✅ Safe"
        )

        st.markdown(f'<div class="info-card"><div class="info-title">Email Content Model</div><div class="info-value">{email_status}</div></div>', unsafe_allow_html=True)


    with col2:

        if url_model_phishing:

            url_status = "🚨 Phishing URL"

        elif any(
            r.get("status") == "suspicious"
            for r in url_results
        ):

            url_status = "⚠️ Suspicious URL"

        elif url_results:

            url_status = "✅ URLs Safe"

        else:

            url_status = "— No URLs"


        st.markdown(f'<div class="info-card"><div class="info-title">URL Security Model</div><div class="info-value">{url_status}</div></div>', unsafe_allow_html=True)


    with col3:

        final_status = (
            "🚨 PHISHING"
            if final_phishing
            else "✅ SAFE"
        )

        st.markdown(f'<div class="info-card"><div class="info-title">Final Decision</div><div class="info-value">{final_status}</div></div>', unsafe_allow_html=True)


    # ========================================================
    # PROBABILITY CHART
    # ========================================================

    st.markdown(
        "<br>",
        unsafe_allow_html=True
    )

    st.subheader(
        "📊 Email Prediction Probability"
    )


    probability_df = pd.DataFrame(
        {
            "Class": [
                "Safe Email",
                "Phishing Email"
            ],

            "Probability": [
                safe_probability,
                phishing_probability
            ]
        }
    )


    fig = px.bar(
        probability_df,
        x="Class",
        y="Probability",
        text="Probability",
        range_y=[0, 100],
        color="Class",
        color_discrete_map={
            "Safe Email": "#00ff96",
            "Phishing Email": "#ff3366"
        }
    )


    fig.update_traces(
        texttemplate="%{text:.2f}%",
        textposition="outside",
        width=0.35
    )


    fig.update_layout(
        height=400,
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color="white"),
        showlegend=False,
        xaxis=dict(
            title="",
            gridcolor="rgba(255,255,255,0.05)"
        ),
        yaxis=dict(
            title="Probability (%)",
            gridcolor="rgba(255,255,255,0.05)"
        ),
        margin=dict(
            l=30,
            r=30,
            t=30,
            b=30
        )
    )


    st.plotly_chart(
        fig,
        use_container_width=True
    )


    # ========================================================
    # MODEL INFORMATION
    # ========================================================

    st.subheader(
        "🧠 Model Information"
    )


    col1, col2, col3 = st.columns(3)


    with col1:

        st.markdown('<div class="info-card"><div class="info-title">Email Classifier</div><div class="info-value">Logistic Regression</div></div>', unsafe_allow_html=True)


    with col2:

        st.markdown('<div class="info-card"><div class="info-title">Text Representation</div><div class="info-value">TF-IDF</div></div>', unsafe_allow_html=True)


    with col3:

        st.markdown('<div class="info-card"><div class="info-title">Explainability</div><div class="info-value">SHAP</div></div>', unsafe_allow_html=True)


    # ========================================================
    # SHAP EXPLANATION
    # ========================================================

    st.markdown('<div class="shap-card"><div class="section-title">🔎 Why did the model make this prediction?</div><div class="section-description">SHAP-based explainability shows which words contributed toward the prediction.</div></div>', unsafe_allow_html=True)


    with st.spinner(
        "Generating explanation..."
    ):

        try:

            def shap_predict(texts):

                cleaned_texts = [
                    clean_text(text)
                    for text in texts
                ]

                vectors = tfidf_vectorizer.transform(
                    cleaned_texts
                )

                return logistic_model.predict_proba(
                    vectors
                )


            masker = shap.maskers.Text(
                r"\W+"
            )


            explainer = shap.Explainer(
                shap_predict,
                masker
            )


            shap_values = explainer(
                [email_text],
                max_evals=100
            )


            values = shap_values.values[0]

            tokens = shap_values.data[0]


            if len(values.shape) == 2:

                phishing_values = values[:, 1]

            else:

                phishing_values = values


            shap_df = pd.DataFrame(
                {
                    "Word": tokens,
                    "SHAP Value": phishing_values
                }
            )


            shap_df = shap_df.dropna()

            shap_df["Word"] = (
                shap_df["Word"].astype(str)
            )


            shap_df = shap_df[
                shap_df["Word"].str.strip() != ""
            ]


            shap_df["Absolute"] = (
                shap_df["SHAP Value"].abs()
            )


            shap_df = (
                shap_df
                .sort_values(
                    "Absolute",
                    ascending=False
                )
                .head(15)
            )


            shap_df = shap_df.sort_values(
                "SHAP Value"
            )


            shap_df["Direction"] = (
                shap_df["SHAP Value"]
                .apply(
                    lambda x:
                    "Phishing"
                    if x > 0
                    else "Safe"
                )
            )


            if len(shap_df) > 0:

                fig_shap = px.bar(
                    shap_df,
                    x="SHAP Value",
                    y="Word",
                    orientation="h",
                    title="Top contributing words",
                    color="Direction",
                    color_discrete_map={
                        "Phishing": "#ff3366",
                        "Safe": "#00ff96"
                    }
                )

                fig_shap.update_traces(
                    width=0.45
                )

                fig_shap.update_layout(
                    height=550,
                    plot_bgcolor="rgba(0,0,0,0)",
                    paper_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="white"),
                    showlegend=False,
                    xaxis=dict(
                        title="SHAP Value",
                        gridcolor="rgba(255,255,255,0.05)"
                    ),
                    yaxis=dict(
                        title="",
                        gridcolor="rgba(255,255,255,0.05)"
                    )
                )

                st.plotly_chart(
                    fig_shap,
                    use_container_width=True
                )

                st.info(
                    """
                    **How to read this chart:**
                    • Positive SHAP value → pushes the prediction toward phishing.
                    • Negative SHAP value → pushes the prediction away from phishing.
                    """
                )

            else:

                st.info(
                    "No significant word-level explanation was generated."
                )

        except Exception as e:

            st.warning(
                "⚠️ SHAP explanation could not be generated."
            )

            with st.expander("Show SHAP error"):
                st.exception(e)


# ============================================================
# FOOTER
# ============================================================

st.markdown('<div class="footer">🛡️ <b>Phishing Email Detection AI</b> &nbsp;|&nbsp; TF-IDF + Logistic Regression &nbsp;|&nbsp; Explainable AI<br><br>Created by - <span class="footer-name">Ritam Golui</span></div>', unsafe_allow_html=True)