#!/data/data/com.termux/files/usr/bin/bash
set -e
KS_FILE="${1:-release.jks}"
ALIAS="${2:-gamekey}"
read -rsp "输入 Keystore 密码 (至少6位): " PASS
echo ""

if ! command -v keytool >/dev/null 2>&1; then
  echo "未检测到 keytool，请先在 Termux 安装: pkg install openjdk-17"
  exit 1
fi

keytool -genkeypair -v \
  -keystore "$KS_FILE" \
  -alias "$ALIAS" \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass "$PASS" -keypass "$PASS" \
  -dname "CN=BaiyouGame, OU=Studio, O=Baiyou, L=Guiyang, ST=Guizhou, C=CN"

SHA256=$(keytool -list -v -keystore "$KS_FILE" -alias "$ALIAS" -storepass "$PASS" \
  | grep -m1 "SHA256:" | sed 's/.*SHA256:[[:space:]]*//; s/://g' | tr 'A-F' 'a-f')

echo ""
echo "=================================================="
echo "1) 打包用 CERT_SHA256 (传给 pack_assets.py):"
echo "$SHA256"
echo ""
echo "2) GitHub Secrets -> SIGN_KEY_ALIAS : $ALIAS"
echo "3) GitHub Secrets -> SIGN_STORE_PASSWORD / SIGN_KEY_PASSWORD : (你刚才输入的密码)"
echo "4) GitHub Secrets -> SIGN_KEYSTORE_BASE64 已写入 keystore_base64.txt"
base64 -w 0 "$KS_FILE" > keystore_base64.txt
echo "=================================================="
