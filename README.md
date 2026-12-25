# 阳光学院校园网路由器认证

OpenWrt / ImmortalWrt 路由器端的校园网自动认证辅助服务，配套安卓管理端（APK），用于个人路由器的网络连接维护。

## 特性

- 路由器端自动认证守护服务：定时探测网络状态，认证失效时自动重新登录
- 外网探测采用随机间隔（默认 10~30 分钟，可自定义分钟/小时），平时不触碰认证门户接口；主探测失败后用备用地址复测，均失败才查门户
- 登录后验证外网连通性；门户显示在线但外网连续 3 次不通时自动强制重登（假在线自愈）；日志记录掉线恢复耗时
- 支持自定义认证门户地址（网页 / APK / 配置均可改）；门户 IP 变化时，只改 TTL 排除里的门户 IP 与 UA3F「门户直连」那一条规则的 IP
- 安卓管理端：状态查看、立即检查、强制登录、注销下线、重启服务、修改认证门户地址与账号密码、自定义探测间隔
- 适配 RaasPortal 认证门户（`api/ip.php`、`api/login.php`、`api/ack_auth.php`）
- 打开/刷新网页状态页（以及 APK 启动/点刷新）时会实时查询一次门户状态并刷新缓存（不自动登录）
- 状态新鲜度提示（缓存过期标黄）、连续认证失败告警（网页/APK）、WAN IP 变化自动触发重检
- 网页与 APK 主界面显示当前版本号；门户 IP 变化时同步更新 TTL 排除 IP 与 UA3F「门户直连」规则 IP（未装 UA3F 则只改 TTL 那条）

## 仓库结构

```
.
├── campus-auth-v1.1.apk          已构建的安卓管理端（v1.1，支持认证门户地址/实时刷新/告警提示）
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
5. 在页面「认证门户」填写学校认证页所在网关地址（形如 `http://10.0.0.1`）和账号密码后保存；换学校/换校区只需改这里。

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

1. 填写认证门户地址（可选，留空不改）、账号、密码 → 点「保存并登录」
2. 认证成功后路由器下所有设备即可上网；之后掉线自动重新认证
3. 功能按钮：立即检查 / 强制登录 / 注销下线 / 重启服务
4. 外网探测间隔：可自定义最小 ~ 最大（分钟/小时），范围 10 秒 ~ 7 天
5. 长按标题可修改路由器 API 地址（默认 `http://192.168.2.1/cgi-bin/campus-auth-api`）

App 不预置、不保存任何账号信息。

## HTTP API（供 App 调用，仅限内网）

`/www/cgi-bin/campus-auth-api`，GET 参数 `action=`：
`status` / `status_live` / `selftest` / `check` / `login` / `logoff` / `restart` / `config` / `setconfig` / `log`

`setconfig` 支持 `user=`、`ciphers=`、`portal=`（认证门户地址，URL 编码）、`interval_min=`、`interval_max=`，可任选组合。

## 免责声明

本项目仅供个人学习与自有设备的网络连接维护使用。请遵守所在学校的网络使用管理规定，不得用于商业用途或任何影响网络正常运行的行为。使用本工具产生的任何后果由使用者自行承担。
