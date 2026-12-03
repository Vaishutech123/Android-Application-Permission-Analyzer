
import streamlit as st
import pandas as pd
import tempfile
import os
import hashlib
import traceback

from androguard.core.apk import APK
from analyzer import classify_permission


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="Android Forensics Analyzer",
    page_icon="🔍",
    layout="wide"
)


# ==================================================
# SECURITY RECOMMENDATIONS
# ==================================================

RECOMMENDATIONS = {
    "android.permission.READ_CONTACTS":
        "Review whether access to contacts is necessary. Contact data may contain sensitive personal information.",

    "android.permission.READ_CALL_LOG":
        "Investigate why the application requests call-log access. Call logs may reveal sensitive communication details.",

    "android.permission.READ_SMS":
        "Review SMS access because messages may contain private conversations or authentication codes.",

    "android.permission.SEND_SMS":
        "Review whether SMS sending is required. Unauthorized SMS activity may create security or financial risks.",

    "android.permission.RECORD_AUDIO":
        "Check whether microphone access is required and review when audio recording may occur.",

    "android.permission.CAMERA":
        "Review camera access and verify that it is necessary for the application's functionality.",

    "android.permission.ACCESS_FINE_LOCATION":
        "Review precise location access because it may expose the user's exact location.",

    "android.permission.ACCESS_COARSE_LOCATION":
        "Review approximate location access and determine whether it is necessary.",

    "android.permission.INTERNET":
        "Review network communication during further analysis. Internet access alone does not indicate malicious activity.",

    "android.permission.READ_EXTERNAL_STORAGE":
        "Review access to files stored on the device.",

    "android.permission.WRITE_EXTERNAL_STORAGE":
        "Review whether the application needs to modify files stored on the device.",

    "android.permission.READ_PHONE_STATE":
        "Review access to phone state and device-related information.",

    "android.permission.BLUETOOTH":
        "Review Bluetooth access and determine whether it is required.",

    "android.permission.BLUETOOTH_CONNECT":
        "Review the application's ability to connect to nearby Bluetooth devices.",

    "android.permission.BLUETOOTH_SCAN":
        "Review whether Bluetooth scanning is necessary.",

    "android.permission.SYSTEM_ALERT_WINDOW":
        "Investigate overlay permission because overlays can potentially imitate other application interfaces.",

    "android.permission.REQUEST_INSTALL_PACKAGES":
        "Review whether the application is allowed to request installation of other applications."
}


# ==================================================
# CUSTOM CSS — ANIMATED CYBERSECURITY THEME
# ==================================================

st.markdown(
    """
    <style>
    .stApp {
        background: linear-gradient(-45deg, #050816, #0b1120, #101b35, #07101f);
        background-size: 400% 400%;
        animation: gradientFlow 18s ease infinite;
        color: #e5e7eb;
    }

    @keyframes gradientFlow {
        0% { background-position: 0% 50%; }
        50% { background-position: 100% 50%; }
        100% { background-position: 0% 50%; }
    }

    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #080d1a, #111827);
        border-right: 1px solid #1e3a5f;
    }

    .main-title {
        font-size: 38px;
        font-weight: 800;
        color: #60a5fa;
        text-shadow: 0 0 18px rgba(59, 130, 246, 0.5);
        animation: fadeIn 1.2s ease-in-out;
    }

    .sub-title {
        color: #94a3b8;
        font-size: 16px;
        animation: fadeIn 1.8s ease-in-out;
    }

    .info-card {
        background: rgba(15, 23, 42, 0.85);
        padding: 22px;
        border-radius: 14px;
        border: 1px solid #1e40af;
        box-shadow: 0 0 15px rgba(37, 99, 235, 0.12);
        transition: all 0.3s ease;
    }

    .info-card:hover {
        transform: translateY(-5px);
        border-color: #38bdf8;
        box-shadow: 0 0 25px rgba(56, 189, 248, 0.3);
    }

    @keyframes fadeIn {
        from { opacity: 0; transform: translateY(15px); }
        to { opacity: 1; transform: translateY(0); }
    }

    .stButton > button {
        background: linear-gradient(90deg, #2563eb, #06b6d4);
        color: white;
        border: 1px solid transparent;
        border-radius: 10px;
        padding: 10px 22px;
        font-weight: 600;
        transition: all 0.3s ease;
    }

    .stButton > button:hover {
        transform: scale(1.03);
        box-shadow: 0 0 20px rgba(6, 182, 212, 0.4);
        border-color: #38bdf8;
    }

    [data-testid="stMetric"] {
        background: rgba(15, 23, 42, 0.8);
        border: 1px solid #1e3a5f;
        padding: 18px;
        border-radius: 14px;
        transition: all 0.3s ease;
        animation: fadeIn 0.8s ease both;
    }

    [data-testid="stMetric"]:hover {
        border-color: #38bdf8;
        box-shadow: 0 0 18px rgba(56, 189, 248, 0.2);
        transform: translateY(-3px);
    }

    div[data-testid="stFileUploader"] {
        background: rgba(15, 23, 42, 0.55);
        border: 1px dashed #2563eb;
        border-radius: 12px;
        padding: 10px;
    }

    @media (prefers-reduced-motion: reduce) {
        *, *::before, *::after {
            animation-duration: 0.01ms !important;
            transition-duration: 0.01ms !important;
        }
    }
    </style>
    """,
    unsafe_allow_html=True
)


# ==================================================
# SESSION STATE
# ==================================================

if "analysis_data" not in st.session_state:
    st.session_state.analysis_data = None


# ==================================================
# SIDEBAR NAVIGATION
# ==================================================

st.sidebar.title("🔍 Mobile Forensics")

st.sidebar.caption(
    "Android Application Permission Analyzer"
)

st.sidebar.markdown("---")

pages = [
    "Dashboard",
    "APK Upload",
    "Application Information",
    "Hash Analysis",
    "Permissions",
    "Risk Categories",
    "Security Recommendations",
    "APK Comparison",
    "Reports"
]

if "selected_page" not in st.session_state:
    st.session_state["selected_page"] = "Dashboard"

# Process navigation requests BEFORE the radio widget is created.
if st.session_state.get("navigate_to_upload", False):
    st.session_state["selected_page"] = "APK Upload"
    st.session_state["navigate_to_upload"] = False

page = st.sidebar.radio(
    "Investigation Sections",
    pages,
    key="selected_page"
)

st.sidebar.markdown("---")

st.sidebar.info(
    """
    This application performs static APK analysis.

    The application is not executed during analysis.
    """
)


# ==================================================
# ANALYSIS FUNCTIONS
# ==================================================

def calculate_sha256(file_path):

    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(4096),
            b""
        ):

            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


def analyze_uploaded_apk(uploaded_file):

    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".apk"
        ) as temp_file:

            temp_file.write(
                uploaded_file.getvalue()
            )

            temp_path = temp_file.name

        sha256_value = calculate_sha256(
            temp_path
        )

        apk = APK(temp_path)

        app_name = (
            apk.get_app_name()
            or "Unknown"
        )

        package_name = (
            apk.get_package()
            or "Unknown"
        )

        version_name = (
            apk.get_androidversion_name()
            or "Unknown"
        )

        permissions = apk.get_permissions()

        results = []

        for permission in permissions:

            risk_level = classify_permission(
                permission
            )

            results.append(
                {
                    "Permission": permission,
                    "Risk Level": risk_level
                }
            )

        return {
            "app_name": app_name,
            "package_name": package_name,
            "version_name": version_name,
            "sha256": sha256_value,
            "file_size": os.path.getsize(
                temp_path
            ),
            "results": results
        }

    finally:

        if (
            temp_path
            and os.path.exists(temp_path)
        ):

            os.remove(temp_path)


# ==================================================
# DASHBOARD HEADER
# ==================================================

st.markdown(
    '<div class="main-title">'
    'Android Forensics Investigation Dashboard'
    '</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="sub-title">'
    'Static APK analysis | Permission investigation | '
    'Security reporting'
    '</div>',
    unsafe_allow_html=True
)

st.markdown("---")


# ==================================================
# APK UPLOAD PAGE
# ==================================================

if page == "APK Upload":

    st.header("📤 APK Upload")

    st.write(
        "Upload an Android APK file to begin static analysis."
    )

    uploaded_file = st.file_uploader(
        "Choose APK File",
        type=["apk"]
    )

    if uploaded_file is not None:

        st.success(
            f"Selected file: {uploaded_file.name}"
        )

        st.write(
            f"File size: "
            f"{uploaded_file.size / 1024:.2f} KB"
        )

        if st.button(
            "Analyze APK",
            type="primary"
        ):

            try:

                with st.spinner(
                    "Analyzing APK..."
                ):

                    analysis_data = (
                        analyze_uploaded_apk(
                            uploaded_file
                        )
                    )

                    analysis_data["file_name"] = (
                        uploaded_file.name
                    )

                    st.session_state.analysis_data = (
                        analysis_data
                    )

                st.success(
                    "APK analysis completed successfully!"
                )

            except Exception as error:

                st.error(
                    f"Analysis failed: {error}"
                )

                st.code(
                    traceback.format_exc()
                )


# ==================================================
# GET ANALYSIS DATA
# ==================================================

analysis_data = (
    st.session_state.analysis_data
)


# ==================================================
# DASHBOARD PAGE
# ==================================================

if page == "Dashboard":

    st.markdown(
        """
        <div style="
            padding: 26px 28px;
            margin: 4px 0 24px 0;
            border-radius: 18px;
            background: linear-gradient(115deg, rgba(30,64,175,.45), rgba(8,145,178,.18));
            border: 1px solid rgba(96,165,250,.45);
            box-shadow: 0 0 28px rgba(37,99,235,.12);
            animation: fadeIn 1s ease-in-out;
        ">
            <div style="color:#7dd3fc; font-size:12px; letter-spacing:3px; font-weight:700;">
                MOBILE APPLICATION SECURITY
            </div>
            <div style="font-size:30px; font-weight:800; color:#f8fafc; margin-top:8px;">
                Analyze. Detect. Secure.
            </div>
            <div style="font-size:15px; color:#cbd5e1; margin-top:8px;">
                Static Android APK investigation and permission risk assessment.
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    if analysis_data is None:
        st.markdown(
            """
            <div class="info-card" style="animation:fadeIn 1.2s ease;">
                <div style="font-size:22px; font-weight:700; color:#e2e8f0;">
                    🛡️ Ready to start an investigation?
                </div>
                <div style="color:#94a3b8; margin-top:8px;">
                    Upload an Android APK to extract its permissions, inspect risk
                    categories, calculate its SHA-256 hash, and generate a report.
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )
        st.write("")
        if st.button("📤  Go to APK Upload", type="primary", key="dashboard_upload_button"):
            st.session_state["navigate_to_upload"] = True
            st.rerun()

        st.caption("No APK analysis is currently stored in this session.")
    else:
        results = analysis_data["results"]
        df = pd.DataFrame(results)

        st.markdown(
            f"""
            <div style="margin: 4px 0 18px 0; animation:fadeIn 1s ease;">
                <div style="font-size:12px; color:#38bdf8; letter-spacing:2px; font-weight:700;">
                    CURRENT INVESTIGATION
                </div>
                <div style="font-size:25px; font-weight:750; color:#f1f5f9;">
                    {analysis_data["app_name"]}
                </div>
                <div style="color:#94a3b8; font-size:13px;">
                    {analysis_data["package_name"]}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

        risk_counts = (
            df["Risk Level"].value_counts().reindex(
                ["HIGH", "MEDIUM", "LOW"], fill_value=0
            )
        ) if not df.empty else pd.Series({"HIGH": 0, "MEDIUM": 0, "LOW": 0})

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("🔑 Total Permissions", len(results))
        col2.metric("🔴 HIGH Risk", int(risk_counts["HIGH"]))
        col3.metric("🟠 MEDIUM Risk", int(risk_counts["MEDIUM"]))
        col4.metric("🟢 LOW Risk", int(risk_counts["LOW"]))

        st.markdown("")
        chart_col, detail_col = st.columns([1.15, 0.85])

        with chart_col:
            st.subheader("📊 Permission Risk Distribution")
            st.bar_chart(risk_counts, color="#38bdf8")

        with detail_col:
            st.subheader("🧾 Analysis Snapshot")
            st.markdown(
                f"""
                <div class="info-card">
                    <div style="color:#94a3b8;font-size:12px;">FILE NAME</div>
                    <div style="color:#e2e8f0;font-weight:650;overflow-wrap:anywhere;">
                        {analysis_data.get("file_name", "Unknown")}
                    </div>
                    <hr style="border-color:#334155;">
                    <div style="color:#94a3b8;font-size:12px;">VERSION</div>
                    <div style="color:#e2e8f0;font-weight:650;">
                        {analysis_data["version_name"]}
                    </div>
                    <hr style="border-color:#334155;">
                    <div style="color:#94a3b8;font-size:12px;">APK SIZE</div>
                    <div style="color:#e2e8f0;font-weight:650;">
                        {analysis_data["file_size"] / 1024:.2f} KB
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

        st.markdown("")
        st.caption(
            "Static analysis only: the APK is inspected without executing the application. "
            "A permission's presence alone does not prove malicious behavior."
        )


# ==================================================
# APPLICATION INFORMATION PAGE
# ==================================================

if page == "Application Information":

    st.header("📱 Application Information")

    if analysis_data is None:

        st.warning(
            "Analyze an APK first."
        )

    else:

        col1, col2 = st.columns(2)

        with col1:

            st.metric(
                "Application Name",
                analysis_data["app_name"]
            )

            st.metric(
                "Package Name",
                analysis_data["package_name"]
            )

        with col2:

            st.metric(
                "Version",
                analysis_data["version_name"]
            )

            st.metric(
                "APK File Size",
                f"{analysis_data['file_size'] / 1024:.2f} KB"
            )

        st.write(
            "File Name:",
            analysis_data.get(
                "file_name",
                "Unknown"
            )
        )


# ==================================================
# HASH ANALYSIS PAGE
# ==================================================

if page == "Hash Analysis":

    st.header("🔐 Hash Analysis")

    if analysis_data is None:

        st.warning(
            "Analyze an APK first."
        )

    else:

        st.write(
            "SHA-256 File Hash"
        )

        st.code(
            analysis_data["sha256"]
        )

        st.info(
            """
            SHA-256 generates a cryptographic hash
            representing the APK file's contents.

            It can help identify the file and check
            whether its contents have changed.
            """
        )


# ==================================================
# PERMISSIONS PAGE
# ==================================================

if page == "Permissions":

    st.header("🔑 Extracted Permissions")

    if analysis_data is None:

        st.warning(
            "Analyze an APK first."
        )

    else:

        df = pd.DataFrame(
            analysis_data["results"]
        )

        if not df.empty:

            search_text = st.text_input(
                "Search Permission"
            )

            if search_text:

                df = df[
                    df["Permission"].str.contains(
                        search_text,
                        case=False,
                        na=False
                    )
                ]

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

            st.caption(
                f"Permissions displayed: {len(df)}"
            )

        else:

            st.info(
                "No permissions were detected."
            )


# ==================================================
# RISK CATEGORIES PAGE
# ==================================================

if page == "Risk Categories":

    st.header("📊 Permission Risk Categories")

    if analysis_data is None:

        st.warning(
            "Analyze an APK first."
        )

    else:

        df = pd.DataFrame(
            analysis_data["results"]
        )

        if not df.empty:

            risk_counts = (
                df["Risk Level"]
                .value_counts()
                .reindex(
                    ["HIGH", "MEDIUM", "LOW"],
                    fill_value=0
                )
            )

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "HIGH Risk",
                int(risk_counts["HIGH"])
            )

            col2.metric(
                "MEDIUM Risk",
                int(risk_counts["MEDIUM"])
            )

            col3.metric(
                "LOW Risk",
                int(risk_counts["LOW"])
            )

            st.bar_chart(
                risk_counts
            )

            selected_category = st.selectbox(
                "Select Risk Category",
                [
                    "HIGH",
                    "MEDIUM",
                    "LOW"
                ]
            )

            filtered_df = df[
                df["Risk Level"]
                == selected_category
            ]

            st.dataframe(
                filtered_df,
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info(
                "No permissions were detected."
            )


# ==================================================
# SECURITY RECOMMENDATIONS PAGE
# ==================================================

if page == "Security Recommendations":

    st.header("🛡️ Security Recommendations")

    if analysis_data is None:

        st.warning(
            "Analyze an APK first."
        )

    else:

        detected_permissions = [
            item["Permission"]
            for item in analysis_data["results"]
        ]

        found_recommendations = []

        for permission in detected_permissions:

            if permission in RECOMMENDATIONS:

                found_recommendations.append(
                    (
                        permission,
                        RECOMMENDATIONS[permission]
                    )
                )

        if found_recommendations:

            for permission, recommendation in (
                found_recommendations
            ):

                with st.expander(
                    permission
                ):

                    st.write(
                        recommendation
                    )

        else:

            st.info(
                "No permissions matched the current "
                "recommendation rules."
            )


# ==================================================
# REPORTS PAGE
# ==================================================

if page == "Reports":

    st.header("📄 Forensic Reports")

    if analysis_data is None:

        st.warning(
            "Analyze an APK first."
        )

    else:

        results = analysis_data["results"]

        df = pd.DataFrame(results)

        st.subheader(
            "CSV Permission Report"
        )

        csv_data = df.to_csv(
            index=False
        )

        st.download_button(
            label="Download Permission Report (CSV)",
            data=csv_data,
            file_name="permission_report.csv",
            mime="text/csv"
        )

        st.markdown("---")

        st.subheader(
            "TXT Investigation Report"
        )

        risk_counts = (
            df["Risk Level"]
            .value_counts()
            .reindex(
                ["HIGH", "MEDIUM", "LOW"],
                fill_value=0
            )
        ) if not df.empty else pd.Series(
            {
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0
            }
        )

        report = f"""
ANDROID APPLICATION PERMISSION ANALYSIS REPORT

============================================

APPLICATION INFORMATION

Application Name: {analysis_data["app_name"]}

Package Name: {analysis_data["package_name"]}

Version: {analysis_data["version_name"]}

File Name: {analysis_data.get("file_name", "Unknown")}

APK File Size: {analysis_data["file_size"]} bytes

SHA-256: {analysis_data["sha256"]}


PERMISSION SUMMARY

Total Permissions: {len(results)}

HIGH Risk Permissions: {risk_counts["HIGH"]}

MEDIUM Risk Permissions: {risk_counts["MEDIUM"]}

LOW Risk Permissions: {risk_counts["LOW"]}


EXTRACTED PERMISSIONS

"""

        for item in results:

            report += (
                f'{item["Permission"]} - '
                f'{item["Risk Level"]}\n'
            )

        report += """

SECURITY RECOMMENDATIONS

"""

        for item in results:

            permission = item["Permission"]

            if permission in RECOMMENDATIONS:

                report += (
                    f"\nPermission: {permission}\n"
                    f"Recommendation: "
                    f"{RECOMMENDATIONS[permission]}\n"
                )

        report += """

ANALYSIS METHODOLOGY

This report was generated using static APK analysis.

The application was not executed during the analysis.

Risk classification is based on the project's
permission classification rules.

The presence of a permission does not independently
prove that an application is malicious.

Further forensic investigation may be required.
"""

        st.download_button(
            label="Download Investigation Report (TXT)",
            data=report,
            file_name="investigation_report.txt",
            mime="text/plain"
        )


# ==================================================
# APK COMPARISON PAGE
# ==================================================

if page == "APK Comparison":

    st.header("⚖️ APK Permission Comparison")

    st.write(
        "Compare two Android APK files and identify "
        "added, removed, and unchanged permissions."
    )

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("Older APK")

        old_apk = st.file_uploader(
            "Upload Older APK",
            type=["apk"],
            key="compare_old_apk"
        )

    with col2:

        st.subheader("Newer APK")

        new_apk = st.file_uploader(
            "Upload Newer APK",
            type=["apk"],
            key="compare_new_apk"
        )

    # Initialize comparison results
    if "comparison_data" not in st.session_state:
        st.session_state.comparison_data = None

    # Compare button
    if st.button(
        "Compare APKs",
        type="primary",
        key="compare_apks_button"
    ):

        if old_apk is None or new_apk is None:

            st.warning(
                "Please upload both APK files before comparing."
            )

        else:

            old_temp_path = None
            new_temp_path = None

            try:

                with st.spinner(
                    "Comparing APK permissions... Please wait."
                ):

                    # Save older APK
                    with tempfile.NamedTemporaryFile(
                        delete=False,
                        suffix=".apk"
                    ) as old_temp:

                        old_temp.write(
                            old_apk.getvalue()
                        )

                        old_temp_path = old_temp.name

                    # Save newer APK
                    with tempfile.NamedTemporaryFile(
                        delete=False,
                        suffix=".apk"
                    ) as new_temp:

                        new_temp.write(
                            new_apk.getvalue()
                        )

                        new_temp_path = new_temp.name

                    # Parse APK files
                    old_package = APK(
                        old_temp_path
                    )

                    new_package = APK(
                        new_temp_path
                    )

                    # Extract permissions
                    old_permissions = set(
                        old_package.get_permissions()
                    )

                    new_permissions = set(
                        new_package.get_permissions()
                    )

                    # Compare permissions
                    added_permissions = sorted(
                        new_permissions - old_permissions
                    )

                    removed_permissions = sorted(
                        old_permissions - new_permissions
                    )

                    unchanged_permissions = sorted(
                        old_permissions & new_permissions
                    )

                    # Store results in session state
                    st.session_state.comparison_data = {
                        "old_name": (
                            old_package.get_app_name()
                            or old_apk.name
                        ),

                        "new_name": (
                            new_package.get_app_name()
                            or new_apk.name
                        ),

                        "old_package": (
                            old_package.get_package()
                            or "Unknown"
                        ),

                        "new_package": (
                            new_package.get_package()
                            or "Unknown"
                        ),

                        "added": added_permissions,

                        "removed": removed_permissions,

                        "unchanged": unchanged_permissions
                    }

                st.success(
                    "APK comparison completed successfully!"
                )

            except Exception as error:

                st.session_state.comparison_data = None

                st.error(
                    f"Comparison failed: {error}"
                )

                st.code(
                    traceback.format_exc()
                )

            finally:

                # Remove temporary files
                if (
                    old_temp_path
                    and os.path.exists(old_temp_path)
                ):

                    os.remove(old_temp_path)

                if (
                    new_temp_path
                    and os.path.exists(new_temp_path)
                ):

                    os.remove(new_temp_path)

    # Display comparison results
    comparison_data = (
        st.session_state.comparison_data
    )

    if comparison_data is not None:

        st.markdown("---")

        st.subheader("Comparison Summary")

        st.write(
            f"Older APK: {comparison_data['old_name']}"
        )

        st.write(
            f"Newer APK: {comparison_data['new_name']}"
        )

        st.caption(
            f"Older package: {comparison_data['old_package']}"
        )

        st.caption(
            f"Newer package: {comparison_data['new_package']}"
        )

        # Warn if different applications are compared
        if (
            comparison_data["old_package"]
            != comparison_data["new_package"]
        ):

            st.warning(
                "These APKs belong to different applications. "
                "This comparison shows permission differences, "
                "not changes between versions of the same app."
            )

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "🟢 Added",
            len(comparison_data["added"])
        )

        col2.metric(
            "🔴 Removed",
            len(comparison_data["removed"])
        )

        col3.metric(
            "⚪ Unchanged",
            len(comparison_data["unchanged"])
        )

        # Added permissions
        st.markdown("---")

        st.subheader("🟢 Added Permissions")

        if comparison_data["added"]:

            st.dataframe(
                pd.DataFrame({
                    "Permission": comparison_data["added"]
                }),
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info(
                "No new permissions detected."
            )

        # Removed permissions
        st.subheader("🔴 Removed Permissions")

        if comparison_data["removed"]:

            st.dataframe(
                pd.DataFrame({
                    "Permission": comparison_data["removed"]
                }),
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info(
                "No permissions were removed."
            )

        # Unchanged permissions
        st.subheader("⚪ Unchanged Permissions")

        if comparison_data["unchanged"]:

            st.dataframe(
                pd.DataFrame({
                    "Permission": comparison_data["unchanged"]
                }),
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info(
                "No unchanged permissions detected."
            )

        # Download comparison report
        comparison_report = []

        for permission in comparison_data["added"]:

            comparison_report.append({
                "Permission": permission,
                "Change": "Added"
            })

        for permission in comparison_data["removed"]:

            comparison_report.append({
                "Permission": permission,
                "Change": "Removed"
            })

        for permission in comparison_data["unchanged"]:

            comparison_report.append({
                "Permission": permission,
                "Change": "Unchanged"
            })

        comparison_df = pd.DataFrame(
            comparison_report
        )

        st.markdown("---")

        st.subheader("📥 Download Comparison Report")

        st.download_button(
            label="Download Comparison Report (CSV)",
            data=comparison_df.to_csv(index=False),
            file_name="apk_comparison_report.csv",
            mime="text/csv",
            key="download_comparison_report"
        )

# ==================================================
# FOOTER
# ==================================================

st.sidebar.markdown("---")

st.sidebar.caption(
    "Android Forensics Mini Project"
)

st.sidebar.caption(
    "Static APK Permission Analysis"
)
