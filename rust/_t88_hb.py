import sys, os, re, datetime
sys.stdout.reconfigure(encoding='utf-8')
p=r'C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\CM941Sim\rust\runstate\heartbeat.log'
size=os.path.getsize(p)
f=open(p,'rb'); f.seek(max(0,size-3_000_000)); data=f.read().decode('utf-8','replace')
lines=data.splitlines()
ev=[]
last_utc=None
for ln in lines:
    m=re.search(r'utc=(\d+)', ln)
    if m: last_utc=int(m.group(1))
    if ('clean-exit' in ln or 'STALLED' in ln) and last_utc:
        ev.append((last_utc, ln.strip()))
import time
print('events in last 3MB:', len(ev))
for u,ln in ev[-12:]:
    print(datetime.datetime.fromtimestamp(u).strftime('%m-%d %H:%M:%S'), '|', ln[:90])