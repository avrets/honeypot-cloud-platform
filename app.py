# ============================================================
# FILE: 4_streamlit_frontend/app.py
# PURPOSE: Public web interface that sends user input to the
#          Cloud Run API and displays the prediction result.
# DEPLOY TO: streamlit.io (free)
# ============================================================

import streamlit as st
import requests
import json

# ── CONFIGURATION — paste your Cloud Run URL here ────────────
API_URL = " https://honeypot-api-448646124655.us-central1.run.app"
# ────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="Honeypot Attack Classifier",
    page_icon="🛡️",
    layout="wide"
)

# ── Header ───────────────────────────────────────────────────
st.title("🛡️ Cloud-Based Network Attack Classifier")
st.markdown(
    """
    **Bachelor's Thesis Demo** | Cloud Platform for Attack Analysis Using Honeypot Data  
    This platform uses a Machine Learning model trained on **NSL-KDD honeypot data**,  
    deployed on **Google Cloud (Vertex AI + Cloud Run)**, to classify network traffic in real time.
    """
)

# ── API Health Check ─────────────────────────────────────────
with st.sidebar:
    st.header("☁️ Cloud Status")
    try:
        resp = requests.get(f"{API_URL}/health", timeout=5)
        if resp.status_code == 200:
            health = resp.json()
            st.success("✅ API Online")
            st.json(health)
        else:
            st.error("❌ API returned an error")
    except Exception as e:
        st.error(f"❌ Cannot reach API\n{e}")
        st.info("Make sure you updated API_URL in app.py")

    st.divider()
    st.markdown("**Architecture:**")
    st.markdown("- 📦 Data → Google Cloud Storage")
    st.markdown("- 🤖 Training → Vertex AI")
    st.markdown("- 🚀 API → Cloud Run (FastAPI)")
    st.markdown("- 🌐 Frontend → Streamlit Cloud")

st.divider()

# ── Input Form ───────────────────────────────────────────────
st.subheader("🔍 Enter Network Connection Features")

tab1, tab2, tab3 = st.tabs(["Basic Features", "Connection Rates", "Destination Host"])

with tab1:
    col1, col2, col3 = st.columns(3)
    with col1:
        st.markdown("**Connection Info**")
        duration       = st.number_input("Duration (s)",      min_value=0.0, value=0.0)
        protocol_type  = st.selectbox  ("Protocol Type",      options=[0, 1, 2],
                                        format_func=lambda x: {0:'tcp',1:'udp',2:'icmp'}[x])
        service        = st.number_input("Service (encoded)", min_value=0, max_value=69, value=19)
        flag           = st.number_input("Flag (encoded)",    min_value=0, max_value=10, value=9)
        src_bytes      = st.number_input("Source Bytes",      min_value=0.0, value=215.0)
        dst_bytes      = st.number_input("Dest Bytes",        min_value=0.0, value=45076.0)

    with col2:
        st.markdown("**Content Features**")
        land               = st.selectbox  ("Land",               [0, 1])
        wrong_fragment     = st.number_input("Wrong Fragments",   min_value=0.0, value=0.0)
        urgent             = st.number_input("Urgent",            min_value=0.0, value=0.0)
        hot                = st.number_input("Hot Indicators",    min_value=0.0, value=0.0)
        num_failed_logins  = st.number_input("Failed Logins",     min_value=0.0, value=0.0)
        logged_in          = st.selectbox  ("Logged In",          [0, 1], index=1)

    with col3:
        st.markdown("**Suspicious Activity**")
        num_compromised    = st.number_input("Compromised",       min_value=0.0, value=0.0)
        root_shell         = st.number_input("Root Shell",        min_value=0.0, value=0.0)
        su_attempted       = st.number_input("Su Attempted",      min_value=0.0, value=0.0)
        num_root           = st.number_input("Num Root",          min_value=0.0, value=0.0)
        num_file_creations = st.number_input("File Creations",    min_value=0.0, value=0.0)
        num_shells         = st.number_input("Shells",            min_value=0.0, value=0.0)
        num_access_files   = st.number_input("Access Files",      min_value=0.0, value=0.0)
        num_outbound_cmds  = st.number_input("Outbound Cmds",     min_value=0.0, value=0.0)
        is_host_login      = st.selectbox  ("Is Host Login",      [0, 1])
        is_guest_login     = st.selectbox  ("Is Guest Login",     [0, 1])

with tab2:
    col1, col2 = st.columns(2)
    with col1:
        count           = st.number_input("Count",            min_value=0.0, value=1.0)
        srv_count       = st.number_input("Srv Count",        min_value=0.0, value=1.0)
        serror_rate     = st.slider("Serror Rate",            0.0, 1.0, 0.0)
        srv_serror_rate = st.slider("Srv Serror Rate",        0.0, 1.0, 0.0)
        rerror_rate     = st.slider("Rerror Rate",            0.0, 1.0, 0.0)
        srv_rerror_rate = st.slider("Srv Rerror Rate",        0.0, 1.0, 0.0)
    with col2:
        same_srv_rate      = st.slider("Same Srv Rate",       0.0, 1.0, 1.0)
        diff_srv_rate      = st.slider("Diff Srv Rate",       0.0, 1.0, 0.0)
        srv_diff_host_rate = st.slider("Srv Diff Host Rate",  0.0, 1.0, 0.0)

with tab3:
    col1, col2 = st.columns(2)
    with col1:
        dst_host_count              = st.number_input("Dst Host Count",             min_value=0.0, max_value=255.0, value=255.0)
        dst_host_srv_count          = st.number_input("Dst Host Srv Count",         min_value=0.0, max_value=255.0, value=255.0)
        dst_host_same_srv_rate      = st.slider("Dst Host Same Srv Rate",           0.0, 1.0, 1.0)
        dst_host_diff_srv_rate      = st.slider("Dst Host Diff Srv Rate",           0.0, 1.0, 0.0)
        dst_host_same_src_port_rate = st.slider("Dst Host Same Src Port Rate",      0.0, 1.0, 0.0)
    with col2:
        dst_host_srv_diff_host_rate = st.slider("Dst Host Srv Diff Host Rate",      0.0, 1.0, 0.0)
        dst_host_serror_rate        = st.slider("Dst Host Serror Rate",             0.0, 1.0, 0.0)
        dst_host_srv_serror_rate    = st.slider("Dst Host Srv Serror Rate",         0.0, 1.0, 0.0)
        dst_host_rerror_rate        = st.slider("Dst Host Rerror Rate",             0.0, 1.0, 0.0)
        dst_host_srv_rerror_rate    = st.slider("Dst Host Srv Rerror Rate",         0.0, 1.0, 0.0)

# ── Predict Button ───────────────────────────────────────────
st.divider()
if st.button("🚀 Classify Traffic", use_container_width=True, type="primary"):

    payload = {
        "duration": duration, "protocol_type": protocol_type,
        "service": service, "flag": flag, "src_bytes": src_bytes,
        "dst_bytes": dst_bytes, "land": land, "wrong_fragment": wrong_fragment,
        "urgent": urgent, "hot": hot, "num_failed_logins": num_failed_logins,
        "logged_in": logged_in, "num_compromised": num_compromised,
        "root_shell": root_shell, "su_attempted": su_attempted,
        "num_root": num_root, "num_file_creations": num_file_creations,
        "num_shells": num_shells, "num_access_files": num_access_files,
        "num_outbound_cmds": num_outbound_cmds, "is_host_login": is_host_login,
        "is_guest_login": is_guest_login, "count": count, "srv_count": srv_count,
        "serror_rate": serror_rate, "srv_serror_rate": srv_serror_rate,
        "rerror_rate": rerror_rate, "srv_rerror_rate": srv_rerror_rate,
        "same_srv_rate": same_srv_rate, "diff_srv_rate": diff_srv_rate,
        "srv_diff_host_rate": srv_diff_host_rate,
        "dst_host_count": dst_host_count, "dst_host_srv_count": dst_host_srv_count,
        "dst_host_same_srv_rate": dst_host_same_srv_rate,
        "dst_host_diff_srv_rate": dst_host_diff_srv_rate,
        "dst_host_same_src_port_rate": dst_host_same_src_port_rate,
        "dst_host_srv_diff_host_rate": dst_host_srv_diff_host_rate,
        "dst_host_serror_rate": dst_host_serror_rate,
        "dst_host_srv_serror_rate": dst_host_srv_serror_rate,
        "dst_host_rerror_rate": dst_host_rerror_rate,
        "dst_host_srv_rerror_rate": dst_host_srv_rerror_rate,
    }

    try:
        with st.spinner("Sending to Cloud Run API..."):
            response = requests.post(f"{API_URL}/predict", json=payload, timeout=15)

        if response.status_code == 200:
            result = response.json()
            st.divider()

            if result["prediction"] == 0:
                st.success(f"## ✅ NORMAL Traffic")
                st.markdown(f"Confidence: **{result['confidence_normal']*100:.1f}%**")
            else:
                st.error(f"## 🚨 ATTACK Detected!")
                st.markdown(f"Confidence: **{result['confidence_attack']*100:.1f}%**")

            col1, col2, col3 = st.columns(3)
            col1.metric("Prediction",      result["label"])
            col2.metric("Normal Prob",    f"{result['confidence_normal']*100:.1f}%")
            col3.metric("Attack Prob",    f"{result['confidence_attack']*100:.1f}%")

            with st.expander("📡 Raw API Response"):
                st.json(result)
        else:
            st.error(f"API Error {response.status_code}: {response.text}")

    except requests.exceptions.ConnectionError:
        st.error("❌ Cannot connect to the Cloud Run API. Check that API_URL is correct.")
    except Exception as e:
        st.error(f"❌ Unexpected error: {e}")

st.divider()
st.caption("Cloud Platform for Attack Analysis | NSL-KDD Honeypot Dataset | Bachelor's Thesis")
