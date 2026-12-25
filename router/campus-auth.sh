#!/bin/sh
# =============================================================================
# campus-auth.sh - 阳光学院 RaasPortal 校园网自动认证（OpenWrt / ImmortalWrt）
#
# 功能：
#   - 在线时每 CHECK_INTERVAL_MIN~MAX 秒随机探测一次外网（generate_204，普通流量）
#   - 只有外网不通时才查询门户（api/ip.php），未认证则自动登录
#     （api/login.php + api/ack_auth.php）——平时不触碰门户接口，降低被检测概率
#   - 登录失败按指数退避重试
#   - 支持 daemon（守护循环）/ check（单次检查）/ login [--force]（登录）
#           / status（查看状态）/ status-json / status-live（实时查一次门户并刷新缓存）
#           / logoff（注销）/ log（看日志）
#           / setportal <url>（修改认证门户地址；仅同步门户 IP 对应的排除/直连条目）
#           / syncportal（仅把 TTL 排除与 UA3F 门户直连规则中的 IP 对齐当前 PORTAL，不动其它规则）/ selftest（自检）
#
# 配置：/etc/campus-auth.conf
# 日志：/tmp/campus-auth.log（同时写入 syslog，标签 campus-auth）
# =============================================================================

. /etc/campus-auth.conf

# 备用外网探测地址（主探测失败后间隔 2 秒复测，避免偶发丢包误判）
[ -n "$PROBE_URL_ALT" ] || PROBE_URL_ALT="http://connectivitycheck.platform.hicloud.com/generate_204"

COOKIE=/tmp/campus-auth.cookie
LOG=/tmp/campus-auth.log
LOCK=/tmp/campus-auth.lock
LOCKFILE=/tmp/campus-auth.flock
STATE_FILE=/tmp/campus-auth.state
WANIP_FILE=/tmp/campus-auth.wanip
ALERT_FILE=/tmp/campus-auth.alert
SW_VERSION="1.1"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

# ---------- 日志 ----------
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"
    logger -t campus-auth "$*" 2>/dev/null
    # 防止日志无限增长：超过 400 行时只保留最近 200 行
    if [ -f "$LOG" ]; then
        _n=$(wc -l < "$LOG" 2>/dev/null || echo 0)
        if [ "$_n" -gt 400 ] 2>/dev/null; then
            tail -n 200 "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
        fi
    fi
}

# ---------- JSON 提取（门户返回为单行 JSON） ----------
json_num() { # $1=json $2=key  -> 数字（可能为负）
    echo "$1" | sed -n 's/.*"'"$2"'":\(-\{0,1\}[0-9][0-9]*\).*/\1/p' | head -n 1
}
json_str() { # $1=json $2=key  -> 字符串
    echo "$1" | sed -n 's/.*"'"$2"'":"\([^"]*\)".*/\1/p' | head -n 1
}

# ---------- 门户地址校验 ----------
# 合法格式：http(s)://域名或IPv4[:端口][/路径]
valid_portal() {
    case "$1" in
        http://*|https://*) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *[!0-9A-Za-z.:/_@-]*) return 1 ;;
    esac
    echo "$1" | grep -qE '^https?://[0-9A-Za-z._-]+(:[0-9]+)?(/[0-9A-Za-z._/-]*)?$'
}

# 取门户主机对应的 IPv4（用于 TTL 排除 / UA3F 白名单）
portal_ip() {
    _h=$(echo "$1" | sed -e 's|^https\?://||' -e 's|/.*$||' -e 's|:.*$||')
    case "$_h" in
        [0-9]*.[0-9]*.[0-9]*.[0-9]*) echo "$_h"; return 0 ;;
    esac
    nslookup "$_h" 2>/dev/null | awk '/^Address [0-9]+:/{ip=$3} END{print ip}'
}

# 是否安装了 UA3F 插件（已安装才同步其门户直连规则）
ua3f_present() {
    [ -x /usr/bin/ua3f ] && [ -f /etc/config/ua3f ]
}

# ---------- 门户请求 ----------
# portal_post <path> [curl 额外参数...]
portal_post() {
    _p=$1; shift
    [ -n "$PORTAL" ] || return 1
    curl -s -m 8 -b "$COOKIE" -c "$COOKIE" -A "$UA" \
        -H "Referer: $PORTAL/" -H "Origin: $PORTAL" \
        "$@" "$PORTAL$_p" 2>/dev/null
}

# 查询当前认证状态
# 返回: 0=已认证  1=未认证  2=门户不可达（WAN 未就绪/网络异常）
# 结果写入 STATE_IP / STATE_ACCT / STATE_LOGINED
# 用文件锁串行化，避免 daemon 巡检与手动 status 并发操作同一 cookie 文件
portal_state() {
    exec 8>>"$LOCKFILE"
    flock 8 2>/dev/null || return 2
    _resp=$(portal_post /api/ip.php -X POST -d '')
    _st=2
    if [ -n "$_resp" ]; then
        _ret=$(json_num "$_resp" ret)
        if [ "$_ret" = "0" ]; then
            STATE_IP=$(json_str "$_resp" ip)
            STATE_ACCT=$(json_str "$_resp" acct)
            STATE_LOGINED=$(json_num "$_resp" logined)
            if [ "$STATE_LOGINED" = "1" ]; then _st=0; else _st=1; fi
        fi
    fi
    flock -u 8 2>/dev/null
    return $_st
}

# 从配置的密文池中随机取一组（每组对应同一密码、不同随机前缀）
pick_cipher() {
    set -- $CAMPUS_PASS_CIPHERS
    _n=$#
    [ "$_n" -gt 0 ] || return 1
    _i=$(awk -v n="$_n" 'BEGIN{srand(); print int(rand()*n)+1}')
    eval "echo \${$_i}"
}

# 执行登录
do_login() {
    _cipher=$(pick_cipher)
    if [ -z "$_cipher" ]; then
        log "登录失败：未配置密码密文（/etc/campus-auth.conf）"
        return 1
    fi
    exec 8>>"$LOCKFILE"
    flock 8 2>/dev/null || return 1
    _data="user=$CAMPUS_USER&pass=$_cipher"
    _resp=$(portal_post /api/login.php -d "$_data")
    _rc=1
    _ret=""
    if [ -z "$_resp" ]; then
        log "登录失败：门户无响应"
    else
        _ret=$(json_num "$_resp" ret)
        _msg=$(json_str "$_resp" msg)
        if [ "$_ret" = "0" ] || [ "$_ret" = "3" ]; then
            # ret=0 认证成功；ret=3 已经认证成功。成功后再回执 ack_auth
            portal_post /api/ack_auth.php -d "$_data" >/dev/null
            _rc=0
        else
            log "认证失败: ret=$_ret msg=$_msg"
        fi
    fi
    flock -u 8 2>/dev/null
    # 登录接口成功后立刻探测外网确认（避免“门户说成功但实际不通”被误记为成功）
    if [ "$_rc" -eq 0 ]; then
        sleep 1 & wait $!
        if probe_online; then
            _now=$(date '+%s')
            if [ -n "$OUTAGE_SINCE" ] && [ "$_now" -ge "$OUTAGE_SINCE" ] 2>/dev/null; then
                log "认证成功 (ret=${_ret:-0}，掉线恢复耗时 $((_now - OUTAGE_SINCE))s)"
                OUTAGE_SINCE=""
            else
                log "认证成功 (ret=${_ret:-0})"
            fi
        else
            log "登录接口返回成功 (ret=${_ret:-0})，但外网验证仍不通，按失败处理"
            _rc=1
        fi
    fi
    return $_rc
}

# 单次探测：访问 generate_204，返回 204 视为外网正常
probe_once() {
    _code=$(curl -s -m 6 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)
    [ "$_code" = "204" ]
}

# 外网探测：主地址失败后隔 2 秒用备用地址复测一次，均失败才判定外网不通
probe_online() {
    probe_once "$PROBE_URL" && return 0
    if [ -n "$PROBE_URL_ALT" ] && [ "$PROBE_URL_ALT" != "$PROBE_URL" ]; then
        sleep 2 & wait $!
        probe_once "$PROBE_URL_ALT" && return 0
    fi
    return 1
}

# 当前 WAN 口 IPv4（用于检测 DHCP 换 IP）
wan_ip() {
    ip -4 addr show wan 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)\/.*/\1/p' | head -n 1
}

# 认证恢复正常时清除连续失败告警
clear_alert() {
    if [ -f "$ALERT_FILE" ]; then
        rm -f "$ALERT_FILE"
        log "连续失败告警已清除（认证恢复正常）"
    fi
    _login_fail=0
    _alerted=0
}

# 把最近一次认证状态缓存到文件，供 LuCI 页面轮询读取（页面轮询不触碰门户）
write_state() { # $1=state(0/1/2)
    _lg=${STATE_LOGINED:-0}
    [ "$1" = "0" ] && _lg=1
    printf '{"state":%s,"ip":"%s","acct":"%s","logined":%s,"time":"%s","ts":%s}\n' \
        "$1" "${STATE_IP:-}" "${STATE_ACCT:-}" "$_lg" "$(date '+%Y-%m-%d %H:%M:%S')" "$(date '+%s')" > "$STATE_FILE"
}

# 单次检查：在线则不动，未认证则登录
# 返回: 0=在线/登录成功  1=登录失败  2=门户不可达
do_check() {
    portal_state
    _st=$?
    case "$_st" in
        0) write_state 0; return 0 ;;
        2) write_state 2; return 2 ;;
        *)
            [ -z "$OUTAGE_SINCE" ] && OUTAGE_SINCE=$(date +%s)
            do_login
            _rc=$?
            [ "$_rc" -eq 0 ] && write_state 0
            return $_rc
            ;;
    esac
}

# ---------- 子命令 ----------
cmd_status() {
    # status 使用独立 cookie 文件，避免干扰守护进程的会话
    COOKIE=/tmp/campus-auth.status.$$
    echo "== 校园网认证状态 =="
    echo "版本: v${SW_VERSION}   门户: ${PORTAL:-未配置}"
    echo "账号: $CAMPUS_USER"
    portal_state
    _st=$?
    case "$_st" in
        0) echo "状态: 已认证 (logined=1)  IP: ${STATE_IP:-?}${STATE_ACCT:+  门户返回账号: $STATE_ACCT}" ;;
        1) echo "状态: 未认证 (logined=0)  IP: ${STATE_IP:-?}" ;;
        *) echo "状态: 门户不可达（WAN 可能未连接或未获取到地址）" ;;
    esac
    if pgrep -f "backend.sh daemon" >/dev/null 2>&1; then
        echo "守护进程: 运行中 (pid=$(pgrep -f 'backend.sh daemon' | tr '\n' ' '))"
    else
        echo "守护进程: 未运行"
    fi
    if [ -f "$LOG" ]; then
        echo "-- 最近日志 --"
        tail -n 8 "$LOG"
    fi
    rm -f "$COOKIE"
    [ "$_st" = "0" ]
}

cmd_status_json() {
    # 只读缓存状态 + 本地信息，不触碰门户（页面每 10 秒轮询调用，必须轻量）
    _daemon=0
    pgrep -f "backend.sh daemon" >/dev/null 2>&1 && _daemon=1
    _ua3f=0
    ua3f_present && _ua3f=1
    set -- $CAMPUS_PASS_CIPHERS
    _state=-1; _sip=""; _sacct=""; _stime=""; _sts=""
    if [ -f "$STATE_FILE" ]; then
        _state=$(sed -n 's/.*"state":\([0-9][0-9]*\).*/\1/p' "$STATE_FILE" | head -n 1)
        _sip=$(sed -n 's/.*"ip":"\([^"]*\)".*/\1/p' "$STATE_FILE" | head -n 1)
        _sacct=$(sed -n 's/.*"acct":"\([^"]*\)".*/\1/p' "$STATE_FILE" | head -n 1)
        _stime=$(sed -n 's/.*"time":"\([^"]*\)".*/\1/p' "$STATE_FILE" | head -n 1)
        _sts=$(sed -n 's/.*"ts":\([0-9][0-9]*\).*/\1/p' "$STATE_FILE" | head -n 1)
    fi
    _age=-1
    [ -n "$_sts" ] && _age=$(( $(date '+%s') - _sts ))
    _stale=0
    if [ "$_age" -lt 0 ] || [ "$_age" -gt $(( ${CHECK_INTERVAL_MAX:-1800} + 300 )) ]; then
        _stale=1
    fi
    _alert=""
    if [ -f "$ALERT_FILE" ]; then
        _alert=$(head -n 1 "$ALERT_FILE" 2>/dev/null | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r')
    fi
    printf '{"state":%s,"ip":"%s","acct":"%s","daemon":%s,"user":"%s","portal":"%s","version":"%s","ua3f":%s,"age":%s,"stale":%s,"alert":"%s","interval_min":%s,"interval_max":%s,"ciphers":%s,"checked_at":"%s"}\n' \
        "${_state:--1}" "$_sip" "$_sacct" "$_daemon" "$CAMPUS_USER" "$PORTAL" "$SW_VERSION" "$_ua3f" \
        "$_age" "$_stale" "$_alert" \
        "${CHECK_INTERVAL_MIN:-180}" "${CHECK_INTERVAL_MAX:-420}" "$#" "${_stime:-}"
    return 0
}

cmd_check() {
    do_check
    _rc=$?
    case "$_rc" in
        0) echo "OK: 在线（或刚刚认证成功）" ;;
        1) echo "FAIL: 认证失败，详见 $LOG" ;;
        2) echo "WARN: 门户不可达" ;;
    esac
    return $_rc
}

# 实时查询一次门户状态并刷新缓存（不登录）；供网页打开/刷新时调用，避免显示过期缓存
cmd_status_live() {
    portal_state
    _st=$?
    case "$_st" in
        0) write_state 0 ;;
        1) write_state 1 ;;
        *) write_state 2 ;;
    esac
    return 0
}

cmd_login() {
    if [ "$1" = "--force" ]; then
        # 强制登录：先注销当前认证，再用配置账号重新登录
        portal_post /api/logoff.php -X POST -d '' >/dev/null
        log "强制登录：已注销当前认证"
        sleep 1
    elif portal_state; then
        write_state 0
        echo "当前已认证（logined=1），无需登录"
        return 0
    fi
    do_login
    _rc=$?
    if [ $_rc -eq 0 ]; then
        write_state 0
        echo "登录成功"
    else
        echo "登录失败，详见 $LOG"
    fi
    return $_rc
}

cmd_logoff() {
    _resp=$(portal_post /api/logoff.php -X POST -d '')
    _ret=$(json_num "$_resp" ret)
    _msg=$(json_str "$_resp" msg)
    log "手动注销: ret=$_ret msg=$_msg"
    # ret=0 注销成功；ret=3 用户不在线（实际已是未认证状态）——两种情况都标记为未认证
    if [ "$_ret" = "0" ] || [ "$_ret" = "3" ]; then
        STATE_LOGINED=0
        STATE_IP=""
        STATE_ACCT=""
        write_state 1
    fi
    echo "注销结果: ret=$_ret ${_msg}"
}

cmd_log() {
    [ -f "$LOG" ] && tail -n 50 "$LOG" || echo "暂无日志"
}

# 按 /etc/campus-auth.conf 中当前的 PORTAL 同步相关规则（由网页写配置后调用）
cmd_syncportal() {
    if [ -z "$PORTAL" ]; then
        echo "门户地址未配置"
        return 1
    fi
    if ! valid_portal "$PORTAL"; then
        echo "门户地址格式不正确: $PORTAL"
        return 1
    fi
    _ip=$(portal_ip "$PORTAL")
    _ua3f=0
    ua3f_present && _ua3f=1
    _ua_changed=0
    # 1) TTL 规则：排除门户 IP（门户流量不改 TTL；与 UA3F 无关）
    if [ -n "$_ip" ] && [ -f /etc/nft-ttl.nft ] && grep -q 'ip daddr != ' /etc/nft-ttl.nft; then
        if ! grep -q "ip daddr != $_ip" /etc/nft-ttl.nft; then
            sed -i "s|ip daddr != [0-9.]*|ip daddr != $_ip|" /etc/nft-ttl.nft
            if command -v nft >/dev/null 2>&1; then
                nft delete table ip ttlfix 2>/dev/null
                nft -f /etc/nft-ttl.nft 2>/dev/null
            fi
        fi
    fi
    # 2) 仅当安装了 UA3F 插件时，才同步其门户直连白名单；未安装则不改任何 UA 规则
    if [ "$_ua3f" = "1" ] && [ -n "$_ip" ] && grep -q '"type":"IP-CIDR"' /etc/config/ua3f; then
        if ! grep -qF "\"match_value\":\"$_ip/32\"" /etc/config/ua3f && ! grep -qF "\"match_value\":\"$_ip\\/32\"" /etc/config/ua3f; then
            sed -i "s|\"type\":\"IP-CIDR\",\"action\":\"DIRECT\",\"match_value\":\"[0-9.]*[\\\\/]*32\"|\"type\":\"IP-CIDR\",\"action\":\"DIRECT\",\"match_value\":\"$_ip/32\"|" /etc/config/ua3f
            _ua_changed=1
        fi
        if [ "$_ua_changed" = "1" ] && [ -x /etc/init.d/ua3f ] && pidof ua3f >/dev/null 2>&1; then
            /etc/init.d/ua3f restart >/dev/null 2>&1
            sleep 2
            [ -x /usr/bin/ua3f-guard.sh ] && /usr/bin/ua3f-guard.sh >/dev/null 2>&1
        fi
    fi
    if [ -z "$_ip" ]; then
        _msg="门户地址已更新: $PORTAL（未能解析 IPv4，未改规则）"
    else
        _msg="门户地址已生效: $PORTAL（IP=$_ip）"
        if [ "$_ua3f" = "0" ]; then
            _msg="$_msg；未检测到 UA3F 插件：仅做认证（TTL 排除 IP 已同步）"
        elif [ "$_ua_changed" = "1" ]; then
            _msg="$_msg；已改 UA3F「门户直连」规则 IP（UA3F 已重启）"
        else
            _msg="$_msg；UA3F「门户直连」规则已是该 IP，未改动"
        fi
    fi
    log "$_msg"
    echo "$_msg"
    return 0
}

# 设置/修改认证门户地址：写回配置并仅同步门户 IP 对应条目（不重启 campus-auth 服务）
cmd_setportal() {
    _new=$(echo "$1" | sed 's|/*$||')
    if ! valid_portal "$_new"; then
        echo "INVALID: 门户地址格式不正确（示例 http://10.0.0.1）"
        return 1
    fi
    if [ "$_new" = "$PORTAL" ]; then
        echo "门户地址未变化: $PORTAL"
        return 0
    fi
    sed -i "s|^PORTAL=.*|PORTAL=\"$_new\"|" /etc/campus-auth.conf
    PORTAL="$_new"
    cmd_syncportal
}

# ---------- 自检（手动触发：一屏 PASS/WARN/FAIL） ----------
st_ok()   { echo "[PASS] $*"; _pass=$((_pass + 1)); }
st_warn() { echo "[WARN] $*"; _warn=$((_warn + 1)); }
st_fail() { echo "[FAIL] $*"; _fail=$((_fail + 1)); }
st_info() { echo "[INFO] $*"; }

cmd_selftest() {
    _pass=0; _warn=0; _fail=0
    echo "== 校园网认证自检 (v${SW_VERSION}) =="

    # 1) 配置
    _pip=""
    if [ -n "$PORTAL" ] && valid_portal "$PORTAL"; then
        _pip=$(portal_ip "$PORTAL")
        st_ok "配置: 认证门户 $PORTAL${_pip:+（IP=$_pip）}"
    else
        st_fail "配置: 认证门户未配置或格式不正确（PORTAL=${PORTAL:-空}）"
    fi
    if [ -n "$CAMPUS_USER" ]; then st_ok "配置: 账号已填写"; else st_fail "配置: 未填写校园网账号"; fi
    set -- $CAMPUS_PASS_CIPHERS
    if [ "$#" -gt 0 ] && [ -n "$1" ]; then st_ok "配置: 密码密文 $# 组"; else st_fail "配置: 未配置密码密文"; fi
    if [ "${CHECK_INTERVAL_MIN:-0}" -ge 10 ] 2>/dev/null && [ "${CHECK_INTERVAL_MAX:-0}" -le 604800 ] 2>/dev/null && [ "${CHECK_INTERVAL_MIN:-0}" -le "${CHECK_INTERVAL_MAX:-0}" ] 2>/dev/null; then
        st_ok "配置: 探测间隔 ${CHECK_INTERVAL_MIN}~${CHECK_INTERVAL_MAX}s（随机）"
    else
        st_fail "配置: 探测间隔非法（${CHECK_INTERVAL_MIN:-?}~${CHECK_INTERVAL_MAX:-?}，需 10 秒~7 天且最小≤最大）"
    fi

    # 2) 守护进程
    if pgrep -f "backend.sh daemon" >/dev/null 2>&1; then
        st_ok "守护进程: 运行中"
    else
        st_fail "守护进程: 未运行"
    fi

    # 3) 门户状态（实时查询一次，只读状态）
    portal_state
    _st=$?
    case "$_st" in
        0) st_ok "门户: 可达且已认证 (logined=1) IP=${STATE_IP:-?}" ;;
        1) st_warn "门户: 可达但未认证 (logined=0) —— 等待守护自动登录或点「立即检查」" ;;
        *) st_fail "门户: 不可达（WAN 未就绪或门户异常）" ;;
    esac

    # 4) 状态缓存新鲜度
    if [ -f "$STATE_FILE" ]; then
        _ts=$(sed -n 's/.*"ts":\([0-9][0-9]*\).*/\1/p' "$STATE_FILE" | head -n 1)
        if [ -n "$_ts" ]; then
            _age=$(( $(date '+%s') - _ts ))
            if [ "$_age" -le $(( ${CHECK_INTERVAL_MAX:-1800} + 300 )) ]; then
                st_ok "状态缓存: ${_age}s 前更新（未过期）"
            else
                st_warn "状态缓存: ${_age}s 前更新，可能已过期（刷新页面可实时确认）"
            fi
        else
            st_warn "状态缓存: 缺少时间戳"
        fi
    else
        st_warn "状态缓存: 尚无（尚未检查过）"
    fi

    # 5) TTL 规则
    if nft list table ip ttlfix >/dev/null 2>&1; then
        _ttl=$(nft list table ip ttlfix 2>/dev/null)
        _tp=$(echo "$_ttl" | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | head -n 1)
        if [ -n "$_pip" ] && echo "$_ttl" | grep -q "ip daddr != $_pip"; then
            st_ok "TTL 规则: ttlfix 已生效（排除门户 $_pip，已命中 ${_tp:-0} 包）"
        else
            st_warn "TTL 规则: ttlfix 已加载但门户排除 IP 与当前配置不一致（重新保存门户地址可同步）"
        fi
    elif [ -f /etc/nft-ttl.nft ]; then
        st_warn "TTL 规则: 文件存在但未加载（检查 /etc/rc.local 是否执行 nft -f /etc/nft-ttl.nft）"
    else
        st_info "TTL 规则: 未启用（仅做认证；防多设备检测需另配 TTL 128）"
    fi

    # 6) 防火墙流量分载
    _fo=$(uci -q get firewall.@defaults[0].flow_offloading 2>/dev/null)
    _foh=$(uci -q get firewall.@defaults[0].flow_offloading_hw 2>/dev/null)
    if [ "$_fo" = "1" ] || [ "$_foh" = "1" ]; then
        st_fail "防火墙: 流量分载已开启（flow_offloading=${_fo:-0} hw=${_foh:-0}），TTL 规则会被绕过，建议关闭"
    else
        st_ok "防火墙: 流量分载已关闭（TTL 规则可生效）"
    fi

    # 7) UA3F / IPv6 / UA 实测
    if ua3f_present; then
        if pidof ua3f >/dev/null 2>&1; then
            st_ok "UA3F: 进程运行中 (pid=$(pidof ua3f | awk '{print $1}'))"
        else
            st_fail "UA3F: 已安装但进程未运行"
        fi
        _chain=$(nft list chain inet UA3F PREROUTING 2>/dev/null)
        if echo "$_chain" | grep -q 'tcp dport 80' && echo "$_chain" | grep -q 'redirect to :1080' && ! echo "$_chain" | grep -q 'tcp dport != 22'; then
            st_ok "UA3F: 规则只拦截 80 端口到 :1080"
        else
            st_warn "UA3F: 规则可能不是“仅拦 80 端口”（检查守护脚本，防止全端口代理拖慢）"
        fi
        if [ -n "$_pip" ] && (grep -qF "\"match_value\":\"$_pip/32\"" /etc/config/ua3f 2>/dev/null || grep -qF "\"match_value\":\"$_pip\\/32\"" /etc/config/ua3f 2>/dev/null); then
            st_ok "UA3F: 门户 IP $_pip 已配置直连（IP-CIDR）"
        else
            st_warn "UA3F: 未找到门户 IP 直连规则（重新保存门户地址可同步）"
        fi
        if ip -6 addr show wan 2>/dev/null | grep -q 'scope global'; then
            st_warn "IPv6: WAN 存在全局 IPv6 地址（可能绕过 TTL/UA 伪装，建议关闭 IPv6）"
        else
            st_ok "IPv6: WAN 无全局 IPv6 地址"
        fi
        # 路由器本机流量不经 LAN PREROUTING，无法在路由器上实测改写；改为校验改写规则配置
        if grep -q '"type":"FINAL"' /etc/config/ua3f 2>/dev/null && grep -q 'Windows NT 10.0' /etc/config/ua3f 2>/dev/null; then
            st_ok "UA3F 配置: 默认改写规则已设为 Windows Chrome（实测请用手机/电脑开 http://httpbin.org/user-agent）"
        else
            st_warn "UA3F 配置: 未找到 Windows Chrome 默认改写规则（检查重写规则）"
        fi
    else
        st_info "UA3F: 未安装（仅做认证，不做 UA 改写相关检查）"
    fi

    # 8) 外网探测
    _c1=$(curl -s -m 6 -o /dev/null -w '%{http_code}' "$PROBE_URL" 2>/dev/null)
    if [ "$_c1" = "204" ]; then st_ok "外网探测: 主地址正常 (204)"; else st_warn "外网探测: 主地址返回 ${_c1:-无响应}（未认证或外网异常时属正常现象）"; fi
    if [ -n "$PROBE_URL_ALT" ] && [ "$PROBE_URL_ALT" != "$PROBE_URL" ]; then
        _c2=$(curl -s -m 6 -o /dev/null -w '%{http_code}' "$PROBE_URL_ALT" 2>/dev/null)
        if [ "$_c2" = "204" ]; then st_ok "外网探测: 备用地址正常 (204)"; else st_warn "外网探测: 备用地址返回 ${_c2:-无响应}"; fi
    fi

    echo "-- 汇总: PASS=$_pass WARN=$_warn FAIL=$_fail --"
    [ "$_fail" -eq 0 ]
}

cmd_daemon() {
    if [ -z "$PORTAL" ]; then
        log "未配置认证门户地址，请在网页或 APK 中填写后重启服务"
        exit 0
    fi
    # 单实例锁（mkdir 原子操作）
    if ! mkdir "$LOCK" 2>/dev/null; then
        _old=$(cat "$LOCK/pid" 2>/dev/null)
        if [ -n "$_old" ] && kill -0 "$_old" 2>/dev/null; then
            log "已有守护实例运行 (pid=$_old)，本实例退出"
            exit 0
        fi
        rm -rf "$LOCK"
        mkdir "$LOCK" 2>/dev/null || exit 1
    fi
    echo $$ > "$LOCK/pid"
    trap 'kill $! 2>/dev/null; rm -rf "$LOCK"; exit 0' TERM INT

    _zombie_limit=${ZOMBIE_LIMIT:-3}
    _zombie_retry=${ZOMBIE_RETRY:-120}
    _fail_alert=${FAIL_ALERT:-3}
    log "守护进程启动 (pid=$$，外网探测间隔 ${CHECK_INTERVAL_MIN}-${CHECK_INTERVAL_MAX}s 随机，备用探测${PROBE_URL_ALT:+已启用}，版本 v${SW_VERSION})"
    _fail=$RETRY_MIN
    _zombie=0
    _login_fail=0
    _alerted=0
    OUTAGE_SINCE=""
    _next_wait=""
    # 启动时先做一次完整检查（门户查询 + 必要时登录）
    do_check
    _rc=$?
    if [ "$_rc" -eq 0 ]; then
        rm -f "$ALERT_FILE"
        _login_fail=0
        _alerted=0
    fi
    _cur_ip=$(wan_ip)
    [ -n "$_cur_ip" ] && echo "$_cur_ip" > "$WANIP_FILE"
    while :; do
        if [ "$_rc" -eq 1 ]; then
            # 登录失败：累计次数，达到阈值写告警；指数退避后重试
            _login_fail=$((_login_fail + 1))
            if [ "$_login_fail" -ge "$_fail_alert" ] && [ "$_alerted" = "0" ]; then
                _amsg="连续 ${_login_fail} 次认证失败，请检查账号/密码或门户状态"
                echo "$_amsg" > "$ALERT_FILE"
                logger -t campus-auth -p daemon.err "$_amsg" 2>/dev/null
                log "告警: $_amsg"
                _alerted=1
            fi
            sleep "$_fail" & wait $!
            _fail=$((_fail * 2))
            [ "$_fail" -gt "$RETRY_MAX" ] && _fail=$RETRY_MAX
            do_check
            _rc=$?
            [ "$_rc" -eq 0 ] && clear_alert
            continue
        fi
        if [ "$_rc" -eq 2 ]; then
            # 门户不可达：WAN 可能正在重拨/重连，10 秒后重试
            sleep 10 & wait $!
            do_check
            _rc=$?
            [ "$_rc" -eq 0 ] && clear_alert
            continue
        fi
        # 在线：随机间隔后探测外网（普通流量，不触碰门户接口）
        _fail=$RETRY_MIN
        if [ -n "$_next_wait" ]; then
            _wait=$_next_wait
            _next_wait=""
        else
            _wait=$(awk -v a="$CHECK_INTERVAL_MIN" -v b="$CHECK_INTERVAL_MAX" 'BEGIN{srand(); print int(a + rand()*(b-a+1))}')
        fi
        sleep "$_wait" & wait $!
        # WAN IP 变化检测（DHCP 换地址后旧会话失效，立即重新检查/登录）
        _cur_ip=$(wan_ip)
        if [ -n "$_cur_ip" ]; then
            _old_ip=$(cat "$WANIP_FILE" 2>/dev/null)
            if [ -n "$_old_ip" ] && [ "$_old_ip" != "$_cur_ip" ]; then
                log "WAN IP 变化: $_old_ip -> $_cur_ip，立即检查认证状态"
                echo "$_cur_ip" > "$WANIP_FILE"
                [ -z "$OUTAGE_SINCE" ] && OUTAGE_SINCE=$(date +%s)
                do_check
                _rc=$?
                [ "$_rc" -eq 0 ] && clear_alert
                continue
            fi
            echo "$_cur_ip" > "$WANIP_FILE"
        fi
        if probe_online; then
            if [ "$_zombie" -gt 0 ]; then
                log "外网恢复正常（此前门户在线但外网不通 ${_zombie} 次）"
            fi
            clear_alert
            _zombie=0
            OUTAGE_SINCE=""
            _rc=0
            continue
        fi
        # 主/备探测均不通 → 才开始查门户，并记录掉线起点
        [ -z "$OUTAGE_SINCE" ] && OUTAGE_SINCE=$(date +%s)
        log "外网探测失败（主/备均不通），检查门户状态"
        portal_state
        _st=$?
        case "$_st" in
            0)
                # 门户显示已认证但外网不通：累计次数，达到阈值强制重新登录
                _zombie=$((_zombie + 1))
                if [ "$_zombie" -ge "$_zombie_limit" ]; then
                    log "连续 ${_zombie} 次门户显示已认证但外网不通，判定会话僵死，强制重新登录"
                    portal_post /api/logoff.php -X POST -d '' >/dev/null
                    sleep 1 & wait $!
                    do_login
                    _rc=$?
                    _zombie=0
                    if [ "$_rc" -eq 0 ]; then
                        write_state 0
                        clear_alert
                    fi
                else
                    log "门户显示已认证但外网不通（第 ${_zombie}/${_zombie_limit} 次），${_zombie_retry}s 后复测"
                    write_state 0
                    _next_wait=$_zombie_retry
                    _rc=0
                fi
                ;;
            1)
                _zombie=0
                do_login
                _rc=$?
                if [ "$_rc" -eq 0 ]; then
                    write_state 0
                    clear_alert
                fi
                ;;
            *)
                write_state 2
                _rc=2
                ;;
        esac
    done
}

case "$1" in
    daemon)      cmd_daemon ;;
    check)       cmd_check ;;
    login)       cmd_login "$2" ;;
    status)      cmd_status ;;
    status-json) cmd_status_json ;;
    status-live) cmd_status_live ;;
    logoff)      cmd_logoff ;;
    log)         cmd_log ;;
    setportal)   cmd_setportal "$2" ;;
    syncportal)  cmd_syncportal ;;
    selftest)    cmd_selftest ;;
    *)           echo "用法: $0 {daemon|check|login [--force]|status|status-json|status-live|logoff|log|setportal <url>|syncportal|selftest}" ;;
esac
