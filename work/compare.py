from frame_report import data
from collections import Counter
import pathlib,sys
def describe(name):
    start,rows=data(name)
    print(name,start,'samples',len(rows),'last stage',rows[-1][2] if rows else '-')
    began=None
    for i,r in enumerate(rows):
        if r[2] in (0,1,2,3) and began is None:began=i
        if began is not None and r[2] in (-1,10,23,24,25,26,27,28):
            seq=rows[began:i+1];began=None
            print(' Mission',round(seq[0][0],3),'to',r[2])
            def metrics(label,a,z):
                print(' %-16s%7.3fs %4d ticks %4d reads %10d B %7.2f MiB'%(label,z[0]-a[0],z[1]-a[1],z[3]-a[3],z[4]-a[4],(z[4]-a[4])/2**20))
            for name2,states in [('preparation',range(0,15)),('state 15',[15]),('states 16-19',range(16,20)),('states 20-21',[20,21]),('state 22',[22])]:
                idx=[k for k,x in enumerate(seq[:-1]) if x[2] in states]
                if len(idx):
                    first=seq[idx[0]];last=seq[idx[-1]+1]
                    metrics(name2,first,last)
                    if name2=='states 20-21':
                        sub=seq[idx[0]:idx[-1]+2]
                        print('   observed entries into 20',sum(row[2]==20 and (not j or sub[j-1][2]!=20) for j,row in enumerate(sub)))
                        lastio=next(x for x in sub if x[3:]==last[3:])
                        print('   final no-read interval %.3fs'%(last[0]-lastio[0]))
            metrics('before state 10',seq[0],r)
            if r[2]==10:
                leave=next((z for z in rows[i+1:] if z[2]!=10),None)
                if leave is not None:metrics('state 10',r,leave)
                entered=next((z for z in rows[i+1:] if z[2] in (-1,28)),None)
                if entered and entered[2]==28:metrics('to battle [28]',seq[0],entered)
if __name__=='__main__':
    for name in sys.argv[1:]:
        if (pathlib.Path(__file__).parent/(name+'.frames')).exists():describe(name)
