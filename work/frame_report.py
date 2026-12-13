import sys,datetime,itertools,pathlib
def data(name):
    f=open(pathlib.Path(__file__).parent/(name+'.frames'))
    start=datetime.datetime.fromisoformat(next(f).split()[0])
    rows=[]
    for line in f:
        parts=line.split()
        if len(parts)==5:rows.append((float(parts[0]),*map(int,parts[1:])))
    return start,rows
if __name__=='__main__':
    start,rows=data(sys.argv[1])
    print(start,'time  state   seconds  ticks   reads  MiB')
    groups=[(key,list(rows)) for key,rows in itertools.groupby(rows,lambda r:r[2])]
    for ix,(state,group) in enumerate(groups):
        a=group[0]
        z=groups[ix+1][1][0] if ix<len(groups)-1 else group[-1]
        print('%8.3f  %3d   %7.3f  %5d  %5d  %7.2f'%(a[0],state,z[0]-a[0],z[1]-a[1],z[3]-a[3],(z[4]-a[4])/2**20))
