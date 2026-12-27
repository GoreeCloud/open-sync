"""A second implementation of the format, to check the first one.

It shares no code with the Rust library: libsodium locks and opens, Python's own
hashlib derives the keys. For made-up data only, never for an app.

  python3 -B second.py PROGRAM   compare with the built `exchange` example
  python3 -B second.py --write   write examples.json again
"""
import ctypes
import ctypes.util
import hashlib
import json
import pathlib
import random
import struct
import subprocess
import sys

EXAMPLES=pathlib.Path(__file__).with_name("examples.json")
SYMBOLS="0123456789ABCDEFGHJKMNPQRSTVWXYZ"
START,STEP,LARGEST=b"GCSYNC\x01\x01",256,64*1024

sodium=ctypes.CDLL(ctypes.util.find_library("sodium") or "libsodium.so.23")
if sodium.sodium_init()<0:raise SystemExit("libsodium does not start")

def aead(name,data,bound,nonce,key,size):
    """One of libsodium's two calls. None if it refuses."""
    out,length=ctypes.create_string_buffer(size),ctypes.c_ulonglong()
    call=getattr(sodium,"crypto_aead_xchacha20poly1305_ietf_"+name)
    before,after=(data,ctypes.c_ulonglong(len(data))),(bound,ctypes.c_ulonglong(len(bound)))
    middle=(*before,*after,None) if name=="encrypt" else (None,*before,*after)
    if call(out,ctypes.byref(length),*middle,nonce,key):return None
    return out.raw[:length.value]

def written(code):
    number=int.from_bytes(code+hashlib.blake2b(b"GCSYNCOD"+code).digest()[:4],"big")
    text="".join(SYMBOLS[number>>5*at&31] for at in reversed(range(32)))
    return "-".join(text[at:at+4] for at in range(0,32,4))
def read(text):
    number=0
    for symbol in text.replace("-",""):number=number<<5|SYMBOLS.index(symbol)
    code=number.to_bytes(20,"big")[:16]
    assert written(code)==text
    return code
def stored(code,app):
    return hashlib.blake2b(app.encode(),key=code,person=b"GCSYNC-app-key-1",digest_size=48).digest()
def bound(head,app,place):
    names=[n.encode() for n in (app,place["profile"],place["collection"],place["record"])]
    return head+b"".join(struct.pack(">H",len(n))+n for n in names)+struct.pack(">QI",place["revision"],place["schema"])
def seal(key,app,place,content,nonce):
    head=START+key[32:]+nonce
    filled=content+b"\x80"
    filled+=bytes(-len(filled)%STEP)
    sealed=head+aead("encrypt",filled,bound(head,app,place),nonce,key[:32],len(filled)+16)
    assert len(sealed)<=LARGEST
    return sealed
def unseal(key,app,place,sealed):
    head,locked=sealed[:48],sealed[48:]
    if head[:8]!=START or head[8:24]!=key[32:]:return None
    filled=aead("decrypt",locked,bound(head,app,place),head[24:],key[:32],len(locked))
    if filled is None:return None
    content=filled.rstrip(b"\0")
    return content[:-1] if content.endswith(b"\x80") and len(filled)-len(content)<STEP else None

def place(chance,n):
    word=lambda:"".join(chance.choice("abcXYZ019_.-") for _ in range(chance.choice((1,5,36,96))))
    return {"profile":word(),"collection":word(),"record":word(),
        "revision":chance.choice((1,2,n+1,2**52,2**64-1)),"schema":chance.choice((0,1,2**32-1))}

def examples():
    """Always the same, so the file only changes when the format does."""
    chance,people=random.Random(20261226),[]
    sizes=[0,1,255,256,257,3000,20,64]
    for number in range(2):
        code,apps=chance.randbytes(16),[]
        for app in ("browser","launcher"):
            key,values=stored(code,app),[]
            for n in range(4):
                where,content,nonce=place(chance,n),chance.randbytes(sizes[len(apps)*4+n]),chance.randbytes(24)
                values.append({**where,"content":content.hex(),"nonce":nonce.hex(),
                    "sealed":seal(key,app,where,content,nonce).hex()})
            apps.append({"app":app,"stored":key.hex(),"values":values})
        people.append({"code":written(code),"apps":apps})
    return json.dumps({"note":"Made-up people. These codes protect nothing.","people":people},indent=1)+"\n"

def compare(program,rounds=400):
    chance=random.Random()
    with subprocess.Popen([program],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as other:
        def ask(question):
            other.stdin.write(json.dumps(question)+"\n");other.stdin.flush()
            return json.loads(other.stdout.readline())
        for n in range(rounds):
            text=ask({"ask":"code"}) if n%2 else written(chance.randbytes(16))
            app,where=chance.choice(("browser","launcher","a","Z"*96)),place(chance,n)
            key,content=stored(read(text),app),chance.randbytes(chance.choice((0,1,40,255,256,5000,65279)))
            question={"code":text,"app":app,**where}
            theirs=bytes.fromhex(ask({**question,"ask":"seal","content":content.hex()})["value"])
            assert unseal(key,app,where,theirs)==content
            mine=seal(key,app,where,content,chance.randbytes(24))
            assert ask({**question,"ask":"open","value":mine.hex()})=={"current":content.hex()}
            # Both refuse the same change.
            at=chance.randrange(len(mine)*8)
            changed=bytearray(mine);changed[at//8]^=1<<at%8
            assert unseal(key,app,where,bytes(changed)) is None
            assert "error" in ask({**question,"ask":"open","value":changed.hex()})
            moved={**where,"revision":where["revision"]-1 or 2}
            assert unseal(key,app,moved,mine) is None and "error" in ask({**question,**moved,"ask":"open","value":mine.hex()})
        other.stdin.close()
    assert other.returncode==0
    print(f"Both implementations agree: {rounds} rounds, libsodium {sodium.sodium_version_string().decode()}")

sodium.sodium_version_string.restype=ctypes.c_char_p
if len(sys.argv)!=2:raise SystemExit(__doc__)
if sys.argv[1]=="--write":EXAMPLES.write_text(examples())
else:
    assert EXAMPLES.read_text()==examples(),"examples.json is not what this program writes"
    compare(sys.argv[1])
