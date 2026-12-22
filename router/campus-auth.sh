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
#           / status（查看状态）/ status-json / logoff（注销）/ log（看日志）
#
# 配置：/etc/campus-auth.conf
# 日志：/tmp/campus-auth.log（同时写入 syslog，标签 campus-auth）
# =============================================================================

. /etc/campus-auth.conf

COOKIE=/tmp/campus-auth.cookie
LOG=/tmp/campus-auth.log
LOCK=/tmp/campus-auth.lock
LOCKFILE=/tmp/campus-auth.flock
STATE_FILE=/tmp/campus-auth.state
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

# ---------- 门户请求 ----------
# portal_post <path> [curl 额外参数...]
portal_post() {
    _p=$1; shift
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
    if [ -z "$_resp" ]; then
        log "登录失败：门户无响应"
    else
        _ret=$(json_num "$_resp" ret)
        _msg=$(json_str "$_resp" msg)
        if [ "$_ret" = "0" ] || [ "$_ret" = "3" ]; then
            # ret=0 认证成功；ret=3 已经认证成功。成功后再回执 ack_auth
            portal_post /api/ack_auth.php -d "$_data" >/dev/null
            log "认证成功 (ret=$_ret)"
            _rc=0
        else
            log "认证失败: ret=$_ret msg=$_msg"
        fi
    fi
    flock -u 8 2>/dev/null
    return $_rc
}

# 外网探测：访问 generate_204，返回 204 视为外网正常
# 返回 0=正常  1=异常（未认证被劫持 / 断网）
probe_online() {
    _code=$(curl -s -m 6 -o /dev/null -w '%{http_code}' "$PROBE_URL" 2>/dev/null)
    [ "$_code" = "204" ]
}

# 把最近一次认证状态缓存到文件，供 LuCI 页面轮询读取（页面轮询不触碰门户）
write_state() { # $1=state(0/1/2)
    _lg=${STATE_LOGINED:-0}
    [ "$1" = "0" ] && _lg=1
    printf '{"state":%s,"ip":"%s","acct":"%s","logined":%s,"time":"%s"}\n' \
        "$1" "${STATE_IP:-}" "${STATE_ACCT:-}" "$_lg" "$(date '+%Y-%m-%d %H:%M:%S')" > "$STATE_FILE"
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
    echo "门户: $PORTAL"
    echo "账号: $CAMPUS_USER"
    portal_state
    _st=$?
    case "$_st" in
        0) echo "状态: 已认证 (logined=1)  IP: ${STATE_IP:-?}  账号: ${STATE_ACCT:-未绑定}" ;;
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
    set -- $CAMPUS_PASS_CIPHERS
    _state=-1; _sip=""; _sacct=""; _stime=""
    if [ -f "$STATE_FILE" ]; then
        _state=$(sed -n 's/.*"state":\([0-9][0-9]*\).*/\1/p' "$STATE_FILE" | head -n 1)
        _sip=$(sed -n 's/.*"ip":"\([^"]*\)".*/\1/p' "$STATE_FILE" | head -n 1)
        _sacct=$(sed -n 's/.*"acct":"\([^"]*\)".*/\1/p' "$STATE_FILE" | head -n 1)
        _stime=$(sed -n 's/.*"time":"\([^"]*\)".*/\1/p' "$STATE_FILE" | head -n 1)
    fi
    printf '{"state":%s,"ip":"%s","acct":"%s","daemon":%s,"user":"%s","interval_min":%s,"interval_max":%s,"ciphers":%s,"checked_at":"%s"}\n' \
        "${_state:--1}" "$_sip" "$_sacct" "$_daemon" "$CAMPUS_USER" \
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
    if [ "$_ret" = "0" ]; then
        STATE_LOGINED=0
        write_state 1
    fi
    echo "注销结果: ret=$_ret ${_msg}"
}

cmd_log() {
    [ -f "$LOG" ] && tail -n 50 "$LOG" || echo "暂无日志"
}

cmd_daemon() {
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

    log "守护进程启动 (pid=$$，外网探测间隔 ${CHECK_INTERVAL_MIN}-${CHECK_INTERVAL_MAX}s 随机)"
    _fail=$RETRY_MIN
    # 启动时先做一次完整检查（门户查询 + 必要时登录）
    do_check
    _rc=$?
    while :; do
        if [ "$_rc" -eq 1 ]; then
            # 登录失败：指数退避后重试
            sleep "$_fail" & wait $!
            _fail=$((_fail * 2))
            [ "$_fail" -gt "$RETRY_MAX" ] && _fail=$RETRY_MAX
            do_check
            _rc=$?
            continue
        fi
        if [ "$_rc" -eq 2 ]; then
            # 门户不可达：WAN 可能正在重拨/重连，10 秒后重试
            sleep 10 & wait $!
            do_check
            _rc=$?
            continue
        fi
        # 在线：随机间隔后探测外网（普通流量，不触碰门户接口）
        _fail=$RETRY_MIN
        _wait=$(awk -v a="$CHECK_INTERVAL_MIN" -v b="$CHECK_INTERVAL_MAX" 'BEGIN{srand(); print int(a + rand()*(b-a+1))}')
        sleep "$_wait" & wait $!
        if probe_online; then
            _rc=0
            continue
        fi
        # 外网不通 → 才查门户并尝试重新认证
        log "外网探测失败，检查门户状态"
        do_check
        _rc=$?
    done
}

case "$1" in
    daemon)      cmd_daemon ;;
    check)       cmd_check ;;
    login)       cmd_login "$2" ;;
    status)      cmd_status ;;
    status-json) cmd_status_json ;;
    logoff)      cmd_logoff ;;
    log)         cmd_log ;;
    *)           echo "用法: $0 {daemon|check|login [--force]|status|status-json|logoff|log}" ;;
esac
