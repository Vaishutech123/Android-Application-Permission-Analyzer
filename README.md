# 🔍 Android Application Permission Analyzer

A Python-based web application for performing static security analysis of Android Application Package (APK) files by examining application permissions and identifying potential security risks.

## 📌 Project Overview

The Android Application Permission Analyzer helps users understand the permissions requested by Android applications. It extracts application information, calculates file hashes, classifies permissions based on predefined security rules, and provides security recommendations.

The application uses static analysis and does not execute the uploaded APK files.

## ✨ Key Features

- **APK Upload:** Upload Android APK files for analysis.
- **Application Information:** Extract application name, package name, version, and file size.
- **SHA-256 Hash Analysis:** Generate a unique SHA-256 hash for file identification and integrity verification.
- **Permission Extraction:** Identify permissions declared in the Android Manifest.
- **Risk Classification:** Categorize permissions into HIGH, MEDIUM, and LOW risk levels using predefined rules.
- **Security Recommendations:** Display recommendations based on identified permissions.
- **APK Comparison:** Compare permissions between two APK files and identify added, removed, and unchanged permissions.
- **Interactive Dashboard:** Visualize analysis results and permission risk distribution.
- **Report Generation:** Export analysis results in CSV and TXT formats.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application development |
| Streamlit | Web application interface |
| Androguard | Android APK analysis |
| Pandas | Data processing |
| Hashlib | SHA-256 hash generation |
| HTML & CSS | Interface styling |

## 🏗️ Project Structure

```text
Android-Application-Permission-Analyzer/
│
├── app.py
├── analyzer.py
├── requirements.txt
└── README.md
```

## ⚙️ Installation and Execution

### 1. Clone the repository

```bash
git clone https://github.com/Vaishutech123/Android-Application-Permission-Analyzer.git
```

### 2. Navigate to the project directory

```bash
cd Android-Application-Permission-Analyzer
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the application

```bash
streamlit run app.py
```

### 5. Open in your browser

```text
http://localhost:8501
```

## 🔬 Methodology

1. Upload an APK file.
2. Validate and parse the APK.
3. Extract application metadata.
4. Generate its SHA-256 hash.
5. Extract declared Android permissions.
6. Classify permissions using predefined risk rules.
7. Generate security recommendations.
8. Visualize the results through the dashboard.
9. Compare APK permissions and export reports.

## ⚠️ Limitations

- The application performs static APK analysis only.
- It does not execute applications or perform dynamic analysis.
- Permission classification is based on predefined rules.
- A HIGH-risk permission does not automatically indicate that an application is malicious.
- The tool is not a complete malware detection solution.

## 🎯 Project Objective

To develop a user-friendly Android security analysis tool that helps identify potentially sensitive application permissions and provides preliminary security
