import ctypes as c, time, os, pathlib
from index_cpk import index,root
decode=c.CDLL(str(pathlib.Path(__file__).resolve().parent/'unpack.dll')).decode
decode.argtypes=(c.c_char_p,c.c_uint,c.c_void_p,c.c_uint)
decode.restype=c.c_int
def run():
    # Synthetic sample for timing, not a reconstruction of any mission.
    out=c.create_string_buffer(160*1024**2)
    for num,limit in [('1',126),('2',180),('3',60),('4',40),('5',30),('6_00',25),('6_10',24),('UI_CHI',42)]:
        path=root/('GRP_'+num+'_BIN.cpk')
        hd,rows,h=index(path)
        raw=packed=cnt=0;t_io=t_decode=0.0
        with path.open('rb') as f:
            for row in sorted(rows,key=lambda r:r['ID']):
                if row['FileSize']==row['ExtractSize']:continue
                start=time.perf_counter()
                f.seek(hd['TocOffset']+row['FileOffset'])
                data=f.read(row['FileSize'])
                tm=time.perf_counter()
                assert row['ExtractSize']<=len(out)
                err=decode(data,len(data),out,row['ExtractSize'])
                stop=time.perf_counter()
                if err:raise RuntimeError(num,row['FileName'],err)
                t_io+=tm-start;t_decode+=stop-tm
                cnt+=1;packed+=len(data);raw+=row['ExtractSize']
                if raw>=limit*2**20:break
        print(num,cnt,round(packed/2**20,1),round(raw/2**20,1),round(t_io,4),round(t_decode,4))
if __name__=='__main__':
    print('group count packedMiB rawMiB readSeconds decodeSeconds')
    run()
