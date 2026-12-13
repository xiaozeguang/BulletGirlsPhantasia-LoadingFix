import sys,os,pathlib,hashlib,tempfile,subprocess
from pathlib import Path
folder=Path(__file__).resolve().parent
game=Path(r'D:\SteamLibrary\steamapps\common\OP2\game.exe')
hashes={'stock':'217c5d7a14fcc15686a32ed067759f03ed3a5e1ff04fecf12b42fb26e2b572d8',
        'loadsync':'9333549fefee41e451b90b2bc1562f0553e0da9c87ed8ee0a01ca0fb0fb48bd4',
        'batch':'39220a978cd6869b7a0f2c54c8972e4dd1974b454ef2f4247ed55848048c2d3a',
        'turbo':'e4b93a5fac2eb791374292e7b547e7fec4d02ca693cdc7dfce1800230b66143d',
        'speed':'26609c2be5766abff53c42484fd966e9099cffebf15e1237307091acc649b011',
        'burst':'c1300c888e96f2b584e887cde3bfffa092e31f168790649383b1f346b8fd9387',
        'fast':'db16dc6080809e34c8000d986bfaad59f94a0b453d768ad2d390112a68cd74ef'}
def sha(data):return hashlib.sha256(data).hexdigest()
def check(state,msg):
    if not state:raise SystemExit(msg)
def switch(target):
    check(target in hashes,'Unknown local build')
    check(game.resolve()==game and not game.is_symlink(),'Unexpected link')
    old=sha(game.read_bytes())
    check(old in hashes.values(),'Unrecognized build or other modification. No change made.')
    if old==hashes[target]:print('Already set to',target);return
    src=folder/('game.'+target+'.exe')
    data=src.read_bytes()
    check(sha(data)==hashes[target],'Incorrect source')
    check(sha((folder/'game.stock.exe').read_bytes())==hashes['stock'],'Backup missing or damaged')
    running=subprocess.run([str(Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'),
        '-NoProfile','-Command',"""if(Get-Process -Name game -ErrorAction SilentlyContinue | Where-Object { !$_.Path -or $_.Path -eq 'D:\\SteamLibrary\\steamapps\\common\\OP2\\game.exe' }){ exit 3 }; exit 0"""])
    check(running.returncode==0,'Please close OP2 and try again.')
    with tempfile.NamedTemporaryFile(dir=game.parent,prefix='op2_local_',suffix='.tmp',delete=False) as tmp:
        staged=Path(tmp.name)
        tmp.write(data);tmp.flush();os.fsync(tmp.fileno())
    try:
        check(sha(staged.read_bytes())==hashes[target] and sha(game.read_bytes())==old,'File changed. Cancelled.')
        os.replace(staged,game)
    finally:
        if staged.exists() and sha(staged.read_bytes())==hashes[target]:staged.unlink()
    check(sha(game.read_bytes())==hashes[target],'Verification failed.')
    print('Installed and verified',target,hashes[target])
if __name__=='__main__':switch(sys.argv[1])
