import pathlib,sys,itertools,collections
from frame_report import data
root=pathlib.Path(__file__).parent
for name in sys.argv[1:]:
    file=root/(name+'.cpu')
    if not file.exists():continue
    rows=[list(map(float,x.split())) for x in file.read_text().splitlines() if len(x.split())>=4]
    print(name,'time  stage  duration  CPU sec   callbacks  extra frames')
    for a,z in zip(rows,rows[1:]):
        if a[1] in (-1,28):continue
        print('%7.3f %3d %9.3f %8.3f %8d  %5d'%(a[0],a[1],z[0]-a[0],(z[2]-a[2])/1e7,z[3]-a[3],(z[4]-a[4]) if len(z)>4 else 0))
    child=root/(name+'.sub')
    if not child.exists():continue
    states=[l.split() for l in child.read_text().splitlines() if len(l.split())==7]
    print('longest observed child states (consecutive samples)')
    groups=[]
    for item,group in itertools.groupby(states,key=lambda x:(x[2],x[3])):
        g=list(group)
        groups.append((float(g[-1][0])-float(g[0][0]),item[0],item[1],int(g[-1][5])-int(g[0][5])))
    for sec,obj,path,size in sorted(groups,reverse=True)[:8]:
        print('%7.3f %s %s %6.2f MiB'%(sec,obj,path,size/2**20))
