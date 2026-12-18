"""Count anonymous daily entries. No URLs, identifiers or event-level logs."""
import csv,sys,re,json
from datetime import date,timedelta
from pathlib import Path
from collections import Counter
fields=['代號','日期','有使用','整頁紅色','其中確認誤報','跳轉前確認','其中留在原頁','感到干擾']
def read_logs(path):
    by_user={}
    totals=Counter()
    with path.open(encoding="utf-8-sig",newline="") as f:
        reader=csv.DictReader(f)
        if reader.fieldnames!=fields:raise ValueError("欄名或順序有誤")
        for i,r in enumerate(reader,2):
            if None in r or None in r.values():raise ValueError(f"第 {i} 列欄位數錯誤")
            if not any(v.strip() for v in r.values()):continue
            if not re.fullmatch("P[0-9]{2,4}",r['代號']):raise ValueError(f"第 {i} 列請用 P 加二至四位數")
            day=date.fromisoformat(r['日期'])
            if day>date.today():raise ValueError(f"第 {i} 列為未來日期")
            days=by_user.setdefault(r['代號'],set())
            if day in days:raise ValueError(f"第 {i} 列重複紀錄")
            days.add(day)
            if any(not re.fullmatch(r'[0-9]{1,6}',r[k]) for k in fields[2:]):raise ValueError(f"第 {i} 列請填非負整數")
            active,red,fp,stops,stay,bother=vals=[int(r[k]) for k in fields[2:]]
            if active>1 or bother>1 or fp>red or stay>stops or (not active and any(vals[1:])):
                raise ValueError(f"第 {i} 列數字不一致")
            totals.update(dict(zip(fields[2:],vals)))
    complete=0
    for days in by_user.values():
        if max(days)-min(days)>timedelta(days=6):raise ValueError("同一代號的紀錄超出七個日曆日")
        complete+=len(days)==7
    if not by_user:return {"狀態":"尚無實測紀錄"}
    return {"填表人數":len(by_user),"連續七天填表人數":complete,"填表人日":sum(map(len,by_user.values())),
            "實際使用人日":totals['有使用'],"感到干擾人日":totals['感到干擾'],
            "整頁紅色次數":totals['整頁紅色'],"其中確認誤報次數":totals['其中確認誤報'],
            "跳轉前確認次數":totals['跳轉前確認'],"其中留在原頁次數":totals['其中留在原頁']}
if __name__=='__main__':
    try:print(json.dumps(read_logs(Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).with_name('week.csv')),ensure_ascii=False,indent=2))
    except (ValueError,OSError) as exc:sys.exit(str(exc))