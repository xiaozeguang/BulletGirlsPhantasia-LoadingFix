from collections import Counter, defaultdict
import csv, os, sys, pathlib
os.chdir(pathlib.Path(__file__).resolve().parent)
def logdata(name):
    with open(name+'.csv') as f:
        for row in csv.DictReader(f):
            if row.get('cycles') is None:continue
            try:
                cycles=Counter({int(k):int(v) for k,v in (e.split(':') for e in row.pop('cycles').split())})
                d={k:int(v) for k,v in row.items()}
            except ValueError:continue
            yield d,cycles
def timeline(name,start,end,step):
    t0=None;total=Counter(); totals=Counter();main=0
    print('  s(end)    r MiB    r ops   CPUcores   privateM   busiest threads (Gcyc)')
    for d,cycles in logdata(name):
        t=d['ms']*.001
        if t>end:break
        if t<start or not t0:
            t0=d;since=d;continue
        total.update(cycles);totals.update(cycles);main=d['main']
        if t-t0['ms']*.001>=step-.015:
            dt=d['ms']-t0['ms']
            print('%8.2f %8.2f %7d     %5.2f      %5d      %s'%(t,(d['readB']-t0['readB'])/1048576,d['reads']-t0['reads'],(d['user100ns']+d['kern100ns']-t0['user100ns']-t0['kern100ns'])/10000/dt,d['private']//1048576,' '.join(('*' if k==main else '')+f'{k}:{v/1e6:.2f}' for k,v in total.most_common(3))))
            t0=d;total.clear()
        last=d
    if totals:print('total %.2fs read %.2f MiB %s ops, main %d'%( (last['ms']-since['ms'])/1000,(last['readB']-since['readB'])/2**20,last['reads']-since['reads'],main),totals.most_common(8))
def stacks(name,start,end,focus):
    from look import fn,img,rel
    tally=defaultdict(Counter);cand=defaultdict(Counter); paths=defaultdict(Counter); keys=defaultdict(Counter)
    def desc(r):
        if img[r-5]==232 and rel(r-4)==0x568f0:
            return 'Sleep@%x'%(r-5)
        return '%x'%r
    with open(name+'.stacks',encoding='ascii',errors='ignore') as f:
        for line in f:
            try:
                ts,tid,module,rip,*rest=line.split()
                ts=int(ts)/1000
                if ts<start:continue
                if ts>end:break
                tid=int(tid);rip=int(rip,16)
                arr=[int(r,16) for r in rest if len(r)<=6]
            except ValueError:continue
            if focus and tid not in focus:continue
            top=('%x'%fn(rip)[0]) if module=='game.exe' else module+'+'+hex(rip//4096*4096)[2:]
            tally[tid][top]+=1
            filt=[r for r in arr if 0x1000<=r<0x6cd850 and (img[r-5]==232 or img[r-2]==255 or img[r-6]==255 or img[r-3]==255)]
            cand[tid].update(set(desc(r) for r in filt))
            paths[tid][top+' | '+' '.join(desc(r) for r in filt[:11])]+=1
            keys[tid][(module,rip)]+=1
    for tid,c in sorted(tally.items(),key=lambda p:-sum(p[1].values()))[:(10 if focus else 5)]:
        print(tid,sum(c.values()),c.most_common(7))
        print('  addresses',' '.join('%s+%x:%d'%(m,r,n) for (m,r),n in keys[tid].most_common(5)))
        print('  returns',' '.join('%s:%d'%(r,n) for r,n in cand[tid].most_common(14)))
        for path,n in paths[tid].most_common(5 if focus else 3):print(' ',n,path)
if __name__=='__main__':
    name=sys.argv[1];args=sys.argv[2:];lo,hi,dt=(list(map(float,args[:3]))+[0,1e5,1][len(args[:3]):])
    if dt>0:timeline(name,lo,hi,dt)
    if dt<=0 or args[3:]:stacks(name,lo,hi,list(map(int,args[3:])))
