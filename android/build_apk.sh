#!/bin/bash
# 构建 校园网认证 APK（不依赖 Gradle，直接用 Android build-tools 34）
# 依赖：JDK 17+、python3、Android SDK build-tools 34 + platform 34 android.jar
# 目录约定：sdk/android-14/（build-tools）、sdk/android-34/android.jar
set -e
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || PY=python
command -v "$PY" >/dev/null 2>&1 || { echo "python not found"; exit 1; }

BT="${BUILD_TOOLS:-sdk/android-14}"
AJ="${ANDROID_JAR:-sdk/android-34/android.jar}"
APP="app"
B="build"
OUT="campus-auth.apk"
KS="keystore.jks"
KS_PASS="${KS_PASS:-changeme123}"

[ -x "$BT/aapt2" ] || [ -x "$BT/aapt2.exe" ] || { echo "build-tools not found in $BT"; exit 1; }
[ -f "$AJ" ] || { echo "android.jar not found: $AJ"; exit 1; }

rm -rf "$B"
mkdir -p "$B/gen" "$B/classes" "$B/dex"

echo "== 1/7 aapt2 compile =="
"$BT/aapt2" compile --dir "$APP/res" -o "$B/res.zip"

echo "== 2/7 aapt2 link =="
"$BT/aapt2" link -o "$B/base.apk" -I "$AJ" --manifest "$APP/AndroidManifest.xml" \
  -R "$B/res.zip" --java "$B/gen" --min-sdk-version 21 --target-sdk-version 34 \
  --version-code 9 --version-name 1.1 --auto-add-overlay

echo "== 3/7 javac =="
javac -source 8 -target 8 -encoding UTF-8 -classpath "$AJ" -d "$B/classes" \
  "$B/gen/com/campus/auth/R.java" "$APP/src/com/campus/auth/MainActivity.java" 2>&1 \
  | grep -v "^warning:" | grep -v "bootstrap class path" || true

echo "== 4/7 d8 =="
"$BT/d8" --lib "$AJ" --min-api 21 --output "$B/dex" "$B/classes/com/campus/auth/"*.class

echo "== 5/7 add classes.dex =="
"$PY" - "$B/base.apk" "$B/dex/classes.dex" <<'PYEOF'
import sys, zipfile
apk, dex = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk, 'a', zipfile.ZIP_DEFLATED) as z:
    z.write(dex, 'classes.dex')
print('classes.dex added')
PYEOF

echo "== 6/7 zipalign =="
"$BT/zipalign" -f 4 "$B/base.apk" "$B/aligned.apk"

echo "== 7/7 sign =="
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -alias campus -keyalg RSA -keysize 2048 \
    -validity 10000 -storepass "$KS_PASS" -keypass "$KS_PASS" \
    -dname "CN=CampusAuth, OU=Home, O=Home, L=Fuzhou, ST=Fujian, C=CN" 2>&1 | tail -1
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
  --out "$OUT" "$B/aligned.apk"

echo "== verify =="
"$BT/apksigner" verify --verbose "$OUT" | head -6
ls -la "$OUT"
