import struct, pathlib
root=pathlib.Path(r'D:\SteamLibrary\steamapps\common\OP2\cpk')
def utf(h,o):
    assert h[o:o+4]==b'@UTF'
    size,rows,strings,blob,name,ncol,stride,n=struct.unpack_from('>IIIIIHHI',h,o+4)
    rows+=o+8;strings+=o+8
    def string(idx):
        k=strings+idx
        return h[k:h.index(b'\0',k)].decode('utf-8',errors='replace')
    p=o+32; fields=[]
    for i in range(ncol):
        tag,idx=struct.unpack_from('>BI',h,p)
        p+=5; typ=tag&15;flag=tag>>4
        fmt='>'+'BbHhIiQqfdIQ'[typ]
        length=struct.calcsize(fmt)
        assert flag in [1,3,5]
        fields.append((string(idx),fmt,flag,typ,length,p))
        if flag==3:p+=length
    out=[]
    for i in range(n):
        p=rows+i*stride;row={}
        for name,fmt,flag,typ,length,cpos in fields:
            if flag==1:continue
            loc=cpos if flag==3 else p
            val=struct.unpack_from(fmt,h,loc)[0]
            if flag==5:p+=length
            row[name]=string(val) if typ==10 else val
            row['_'+name]=(loc,fmt)
        assert p==rows+(i+1)*stride
        out.append(row)
    return out
def index(file):
    with file.open('rb') as f:
        h=f.read(2048)
        hdr=utf(h,16)[0]
        h+=f.read(hdr['ContentOffset']-2048)
        entries=utf(h,hdr['TocOffset']+16)
        return hdr,entries,h
if __name__=='__main__':
    for file in sorted(root.glob('*.cpk')):
        hd,rows,h=index(file)
        if file.name=='GRP_2_BIN.cpk':
            print({k:v for k,v in hd.items() if k[0]!='_'})
            print(rows[0])
        print(file.name,len(rows),sum(r['ExtractSize']>r['FileSize'] for r in rows),round(sum(r['ExtractSize'] for r in rows)/2**20),round(file.stat().st_size/2**20),max(r['ExtractSize'] for r in rows)//1024,rows[0]['FileName'],rows[-1]['FileName'])
