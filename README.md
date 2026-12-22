# 阳光学院校园网路由器认证

OpenWrt / ImmortalWrt 路由器端的校园网自动认证辅助服务，配套安卓管理端（APK），用于个人路由器的网络连接维护。

## 特性

- 路由器端自动认证守护服务：定时探测网络状态，认证失效时自动重新登录
- 外网探测采用随机间隔（默认 10~30 分钟，可自定义分钟/小时），平时不触碰认证门户接口
- 安卓管理端：状态查看、立即检查、强制登录、注销下线、重启服务、修改账号密码、自定义探测间隔
- 适配 RaasPortal 认证门户（`api/ip.php`、`api/login.php`、`api/ack_auth.php`）

## 仓库结构

```
.
├── campus-auth-v1.0.apk          已构建的安卓管理端（Release 附件同款）
├── router/                       路由器端源码（OpenWrt）
│   ├── campus-auth.sh            核心脚本（守护/检查/登录/状态）
│   ├── campus-auth.conf.example  配置模板（复制为 /etc/campus-auth.conf 后填写）
│   ├── campus-auth.init          procd 服务（/etc/init.d/campus-auth）
│   ├── 99-campus-auth            WAN up 热插拔钩子
│   ├── campus-auth-api           HTTP API（/www/cgi-bin/campus-auth-api）
│   ├── luci-app-campus-auth.json          LuCI 菜单（服务 → 校园网认证）
│   ├── luci-app-campus-auth.acl.json      LuCI 权限
│   └── campus-auth.js            LuCI 页面视图
├── tools/
│   ├── gen_ciphers.py            生成密码密文（本机运行）
│   └── deploy.py                 一键部署到路由器（plink/SSH）
└── android/                      安卓工程（无 Gradle，build-tools 直接构建）
    ├── build_apk.sh              构建脚本
    └── app/
        ├── AndroidManifest.xml
        ├── res/…
        └── src/com/campus/auth/MainActivity.java
```

## 路由器端部署

1. 生成密码密文（本机需有 openssl / Python 3）：
   ```bash
   python tools/gen_ciphers.py <密码> -n 24 --conf
   ```
2. 复制模板并填写：
   ```bash
   cp router/campus-auth.conf.example router/campus-auth.conf
   # 编辑 PORTAL / CAMPUS_USER / CAMPUS_PASS_CIPHERS
   ```
3. 一键部署（需要 PuTTY 的 plink 在 PATH 中）：
   ```bash
   python tools/deploy.py --password <路由器 root 密码>
   ```
   部署会：上传 8 个文件到对应位置 → 设置开机自启 → 重启服务 → 刷新 LuCI 缓存。
4. 浏览器打开路由器后台 → 服务 → 校园网认证（或使用 APK）。

> 提示：路由器上如已安装防检测类组件（TTL 固定、UA 伪装等），与本服务互不冲突，可同时使用。

## 安卓端构建

需要 JDK 17 与 Android SDK build-tools 34 + platform-34 的 `android.jar`，
分别放到 `android/sdk/android-14/`（build-tools）与 `android/sdk/android-34/`（platform）后：

```bash
cd android && bash build_apk.sh
```

产物为 `android/校园网认证.apk`（自签名 keystore 首次自动生成）。

## 使用说明（APK）

手机连路由器 WiFi 后打开「校园网认证」：

1. 输入校园网账号、密码 → 点「保存并登录」
2. 认证成功后路由器下所有设备即可上网；之后掉线自动重新认证
3. 功能按钮：立即检查 / 强制登录 / 注销下线 / 重启服务
4. 外网探测间隔：可自定义最小 ~ 最大（分钟/小时），范围 10 秒 ~ 7 天
5. 长按标题可修改路由器 API 地址（默认 `http://192.168.2.1/cgi-bin/campus-auth-api`）

App 不预置、不保存任何账号信息。

## HTTP API（供 App 调用，仅限内网）

`/www/cgi-bin/campus-auth-api`，GET 参数 `action=`：
`status` / `check` / `login` / `logoff` / `restart` / `config` / `setconfig` / `log`

## 免责声明

本项目仅供个人学习与自有设备的网络连接维护使用。请遵守所在学校的网络使用管理规定，不得用于商业用途或任何影响网络正常运行的行为。使用本工具产生的任何后果由使用者自行承担。
