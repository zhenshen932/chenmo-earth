# LayaAir H5 纯本地加密加固壳工程

## 两种构建方式（二选一）

### 方式 A（推荐：本地 Termux 加密，云端只收密文）
1. 在 Termux 生成正式签名证书：
   ```bash
   bash tools/gen_keystore.sh release.jks gamekey
   ```
   把输出的 4 个值填入 GitHub 仓库 `Settings -> Secrets and variables -> Actions`：
   - `SIGN_KEYSTORE_BASE64`（`keystore_base64.txt` 里的整段内容）
   - `SIGN_STORE_PASSWORD`
   - `SIGN_KEY_ALIAS`（如 `gamekey`）
   - `SIGN_KEY_PASSWORD`
2. 在 Termux 运行本地加密打包：
   ```bash
   python3 tools/pack_assets.py \
     --apk /sdcard/Download/客户新包.apk \
     --cert-sha256 <刚才生成的64位CERT_SHA256> \
     --out .
   ```
3. 提交 `app/src/main/assets/core.pak`、`app/src/main/cpp/vault_factors_gen.h`、`app/src/main/res/mipmap-*`、`pack_meta.json` 并推送到 GitHub（**切勿把 `.jks` 推送上去**），Actions 会自动校验指纹一致性、编译 C++ `libcore.so`、R8 混淆并输出已签名的加固 APK。

### 方式 B（零指纹手误：私有仓库云端一条龙）
在**私有** GitHub 仓库配好上述 4 个 Secrets，把原包放到 `orig_apk/input.apk` 推送触发 Actions，Workflow 会自动提取 Keystore 的精确 SHA-256 并现场运行 `pack_assets.py` -> 编译 -> 签名。
