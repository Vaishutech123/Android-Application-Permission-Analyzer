
from androguard.core.apk import APK

HIGH_RISK = [
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_PHONE_STATE"
]

MEDIUM_RISK = [
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.BLUETOOTH",
    "android.permission.BLUETOOTH_CONNECT"
]


def classify_permission(permission):

    if permission in HIGH_RISK:
        return "HIGH"

    elif permission in MEDIUM_RISK:
        return "MEDIUM"

    else:
        return "LOW"


def analyze_apk(file_path):

    try:
        apk = APK(file_path)

        print("\n===== ANDROID APK ANALYSIS =====")

        print("App Name:", apk.get_app_name())
        print("Package Name:", apk.get_package())

        print("\n===== PERMISSION ANALYSIS =====")

        permissions = apk.get_permissions()

        for permission in permissions:

            risk = classify_permission(permission)

            print(f"{permission} --> {risk}")

        print("\n===== ANALYSIS COMPLETED =====")

    except Exception as error:

        print("Error analyzing APK:", error)


if __name__ == "__main__":

    file_path = input("Enter the APK file path: ")

    analyze_apk(file_path)
