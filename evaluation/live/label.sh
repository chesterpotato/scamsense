#!/bin/sh
# Usage: sh label.sh start | status | stop
cd "$(dirname "$0")" || exit 1
umask 077
running() { [ -f server.pid ] && ps -o args= -p "$(cat server.pid)" 2>/dev/null | grep -q scamsense-label_server.py; }
case "$1" in
  start)
    if running; then echo "已經在執行（$(hostname)）。"; exit 0; fi
    nohup python3 scamsense-label_server.py > server.log 2>&1 < /dev/null &
    echo $! > server.pid
    sleep 2
    if running; then echo "已啟動（$(hostname)）。"; else echo '啟動失敗：'; tail -n 5 server.log; exit 1; fi ;;
  status)
    if running; then echo "執行中（$(hostname)）。"; else echo "沒有在這台機器執行（$(hostname)）。"; fi
    for f in labels-*.json; do [ -f "$f" ] && echo "$f：$(grep -cE '"(scam|gone|other|unsure)"' "$f") 張"; done ;;
  stop)
    if running; then kill "$(cat server.pid)" && rm -f server.pid && echo '已停止。'; else echo '沒有在這台機器執行。'; fi ;;
  *) echo '用法：sh label.sh start | status | stop'; exit 1 ;;
esac
exit 0
